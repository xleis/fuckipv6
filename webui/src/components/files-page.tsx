import * as Dialog from "@radix-ui/react-dialog";
import {
  AlertTriangle,
  ArrowDownToLine,
  ArrowLeft,
  ArrowUpFromLine,
  File as FileIcon,
  Folder,
  FolderPlus,
  FolderOpen,
  HardDrive,
  LoaderCircle,
  Pause,
  Pencil,
  Play,
  RefreshCw,
  Search,
  Trash2,
  Upload,
  Users,
  ArrowLeftRight,
  X,
} from "lucide-react";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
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
  | { kind: "rename"; entry: FileDirectoryEntry }
  | { kind: "delete"; entry: FileDirectoryEntry };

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

type FileError = {
  titleKey: string;
  detail: string;
};

type LoadState = "idle" | "loading" | "ready" | "error";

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

function fileStatusMessage(
  locale: Locale,
  state: LoadState,
  error: FileError | null,
): JSX.Element | null {
  if (state === "loading") {
    return (
      <div className="loading-panel" role="status">
        <LoaderCircle className="spin" size={18} />
        <div>
          <strong>{label(locale, "file.page.loading")}</strong>
          <p>{label(locale, "file.page.loading_detail")}</p>
        </div>
      </div>
    );
  }
  if (state === "error" && error) {
    return (
      <div className="file-error" role="alert">
        <AlertTriangle size={18} />
        <div>
          <strong>{label(locale, error.titleKey)}</strong>
          <p>{error.detail}</p>
        </div>
      </div>
    );
  }
  return null;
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
  const [selectedTargetKey, setSelectedTargetKey] = useState("");
  const [directoryPath, setDirectoryPath] = useState("");
  const [directoryFilter, setDirectoryFilter] = useState("");
  const [listing, setListing] = useState<FileDirectoryListing | null>(null);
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
  const [networkFilter, setNetworkFilter] = useState("");
  const [transfersOpen, setTransfersOpen] = useState(false);
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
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

  const selectedTarget = useMemo(
    () =>
      targets.find((target) => targetKey(target) === selectedTargetKey) ?? null,
    [selectedTargetKey, targets],
  );
  const localFileState =
    snapshot.file_capability?.state ??
    snapshot.capabilities?.capabilities.find(
      (capability) => capability.kind === "file",
    )?.state ??
    "unknown";
  const activeTransfers = transfers.filter(isActiveTransfer).length;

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
        setSelectedTargetKey((current) => {
          if (nextTargets.some((target) => targetKey(target) === current)) {
            return current;
          }
          const preferred = nextTargets.find(
            (target) =>
              target.network_name === selectedNetwork ||
              target.network_id === selectedNetwork,
          );
          return nextTargets.length
            ? targetKey(preferred ?? nextTargets[0])
            : "";
        });
        setTargetsState("ready");
      } catch (error) {
        if (signal.aborted) return;
        setTargets([]);
        setSelectedTargetKey("");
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

  useEffect(() => {
    if (!selectedTarget) return;
    const controller = new AbortController();
    const query = targetQuery(selectedTarget);
    query.set("path", directoryPath);
    query.set("limit", String(DIRECTORY_PAGE_LIMIT));
    void apiRequest<unknown>(`${FILE_DIRECTORY_PATH}?${query}`, {
      signal: controller.signal,
    })
      .then((payload) => {
        if (controller.signal.aborted) return;
        setLoadingMore(false);
        setListing(parseDirectory(payload));
        setDirectoryError(null);
        setDirectoryState("ready");
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted) return;
        setLoadingMore(false);
        setListing(null);
        setDirectoryError(fileError(locale, error));
        setDirectoryState("error");
      });
    return () => {
      controller.abort();
      pagination.current?.abort();
      pagination.current = null;
    };
  }, [directoryPath, directoryRefresh, locale, selectedTarget]);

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

  const selectTarget = (key: string) => {
    setSelectedTargetKey(key);
    setDirectoryFilter("");
    setDirectoryPath("");
    setListing(null);
    setDirectoryState("loading");
    setDirectoryError(null);
    setUploadFile(null);
    setUploadNotice(null);
    setUploadError(null);
    setDownloadError(null);
    if (uploadInputRef.current) uploadInputRef.current.value = "";
  };

  const navigateDirectory = (path: string) => {
    if (path === directoryPath) return;
    setDirectoryPath(path);
    setDirectoryFilter("");
    setListing(null);
    setDirectoryState("loading");
    setDirectoryError(null);
  };

  const loadMore = async () => {
    if (!selectedTarget || !listing?.next_cursor || pagination.current) return;
    const controller = new AbortController();
    pagination.current = controller;
    const query = targetQuery(selectedTarget);
    query.set("path", directoryPath);
    query.set("limit", String(DIRECTORY_PAGE_LIMIT));
    query.set("cursor", listing.next_cursor);
    setLoadingMore(true);
    setDirectoryError(null);
    try {
      const page = parseDirectory(
        await apiRequest<unknown>(`${FILE_DIRECTORY_PATH}?${query}`, { signal: controller.signal }),
      );
      if (controller.signal.aborted) return;
      setListing((current) =>
        current
          ? {
              ...page,
              entries: [...current.entries, ...page.entries],
            }
          : page,
      );
      setDirectoryState("ready");
    } catch (error) {
      if (!controller.signal.aborted) setDirectoryError(fileError(locale, error));
    } finally {
      if (pagination.current === controller) {
        pagination.current = null;
        setLoadingMore(false);
      }
    }
  };

  const refreshDirectory = () => {
    setDirectoryState("loading");
    setDirectoryError(null);
    setDirectoryRefresh((value) => value + 1);
  };

  const refreshTransfers = () => {
    setTransferRefresh((value) => value + 1);
  };

  const uploadSelectedFile = async () => {
    if (!selectedTarget || !uploadFile || uploading) return;
    if (uploadFile.size > MAX_WEB_FILE_BYTES) {
      setUploadError({
        titleKey: "file.page.error.upload_too_large",
        detail: tr(locale, "file.page.error.upload_too_large_detail", {
          limit: formatBytes(locale, MAX_WEB_FILE_BYTES),
        }),
      });
      return;
    }
    const path = childPath(directoryPath, uploadFile.name);
    if (!path) {
      setUploadError({
        titleKey: "file.page.error.invalid_filename",
        detail: label(locale, "file.page.error.invalid_filename_detail"),
      });
      return;
    }
    const query = targetQuery(selectedTarget);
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
          body: uploadFile,
        },
      );
      if (!response.ok || payload === null) {
        throw new HttpError(response.status, null);
      }
      setUploadNotice(
        tr(locale, "file.page.upload_started", {
          name: entryName(path),
        }),
      );
      setUploadFile(null);
      if (uploadInputRef.current) uploadInputRef.current.value = "";
      refreshDirectory();
      refreshTransfers();
    } catch (error) {
      setUploadError(fileError(locale, error));
    } finally {
      setUploading(false);
    }
  };

  const sendFileOperation = async (operation: FileOperation): Promise<FileOperationResult> => {
    if (!selectedTarget) throw new Error("File target is unavailable");
    const result = await apiRequest<unknown>(FILE_OPERATIONS_PATH, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        peer: selectedTarget.peer,
        network_id: selectedTarget.network_id,
        share_id: selectedTarget.share_id,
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

  const submitFileOperation = async () => {
    if (!selectedTarget || !operationDialog || operationBusy) return;
    setOperationBusy(true);
    setOperationError(null);
    setOperationNotice(null);
    try {
      if (operationDialog.kind === "create_directory") {
        const path = childPath(directoryPath, operationName.trim());
        if (!path) throw new Error("invalid_file_name");
        await sendFileOperation({ kind: "create_directory", path });
        setOperationNotice(tr(locale, "file.page.operation.created", { name: entryName(path) }));
      } else if (operationDialog.kind === "rename") {
        const name = operationName.trim();
        const destination = childPath(directoryPath, name);
        if (!destination) throw new Error("invalid_file_name");
        if (destination === operationDialog.entry.path) {
          setOperationDialog(null);
          return;
        }
        await sendFileOperation({
          kind: "rename",
          source: operationDialog.entry.path,
          destination,
        });
        setOperationNotice(tr(locale, "file.page.operation.renamed", {
          from: entryName(operationDialog.entry.path),
          to: entryName(destination),
        }));
      } else {
        const result = await sendFileOperation({
          kind: "read_version",
          path: operationDialog.entry.path,
        });
        if (result.kind !== "version") throw new Error("File version is missing");
        await sendFileOperation({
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

  const downloadEntry = async (entry: FileDirectoryEntry) => {
    if (!selectedTarget || entry.is_directory || downloadingPath) return;
    if (entry.size > MAX_WEB_FILE_BYTES) {
      setDownloadError({
        titleKey: "file.page.error.download_too_large",
        detail: tr(locale, "file.page.error.download_too_large_detail", {
          limit: formatBytes(locale, MAX_WEB_FILE_BYTES),
        }),
      });
      return;
    }
    setDownloadingPath(entry.path);
    setDownloadError(null);
    try {
      const pending = await apiRequest<PendingDownload>(FILE_DOWNLOADS_PATH, {
        method: "POST",
        body: JSON.stringify({
          peer: selectedTarget.peer,
          network_id: selectedTarget.network_id,
          share_id: selectedTarget.share_id,
          path: entry.path,
        }),
      });
      newDownloadAnchor(
        `${FILE_DOWNLOADS_PATH}/${encodeURIComponent(pending.token)}`,
        entryName(entry.path),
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
  const entries = (listing?.entries ?? []).filter(({ path }) =>
    entryName(path).toLocaleLowerCase(locale).includes(filter),
  );

  const networkNames = [...new Set(targets.map((target) => target.network_name))];
  const activeNetwork =
    networkFilter && networkNames.includes(networkFilter)
      ? networkFilter
      : networkNames[0] ?? "";
  const visibleTargets = targets.filter(
    (target) => target.network_name === activeNetwork,
  );
  const peerLabel = (target: FilePeerTarget) =>
    snapshot.topology?.nodes.find(
      (node) =>
        node.node_id === target.peer ||
        node.node_id === `node_${target.peer}`,
    )?.display_name?.trim() ||
    snapshot.peers.find((peer) => peer.peer_id === target.peer)?.virtual_ipv4 ||
    snapshot.peers.find((peer) => peer.peer_id === target.peer)?.virtual_ipv6 ||
    label(locale, "file.page.target.unknown_peer");
  const shareLabel = (target: FilePeerTarget) =>
    visibleTargets.filter((item) => item.peer === target.peer).length > 1
      ? ` · ${label(locale, "file.page.target.share_short")} ${target.share_id.slice(0, 8)}`
      : "";

  return (
    <div className="page-content-stack files-page">
      <section className="surface-card files-local-state">
        <div className="card-heading">
          <h3>{label(locale, "file.page.local_state.title")}</h3>
          <span
            className={`status-pill ${localFileState === "enabled" ? "good" : localFileState === "degraded" ? "warn" : "neutral"}`}
          >
            {label(locale, `status.capability.${localFileState}`)}
          </span>
        </div>
        <p className="muted-copy">
          {label(locale, "file.page.local_state.detail")}
        </p>
        <p className="field-help">
          {label(locale, "file.page.local_state.note")}
        </p>
      </section>

      {fileStatusMessage(locale, targetsState, targetsError)}
      {targetsState === "error" ? (
        <button
          className="secondary-button"
          type="button"
          onClick={() => {
            const controller = new AbortController();
            void loadTargets(controller.signal);
          }}
        >
          <RefreshCw size={16} />
          {label(locale, "file.page.retry")}
        </button>
      ) : null}

      {targetsState === "ready" && targets.length === 0 ? (
        <section
          className="surface-card files-empty"
        >
          <Users size={22} />
          <div>
            <h3>{label(locale, "file.page.no_targets.title")}</h3>
            <p>{label(locale, "file.page.no_targets.detail")}</p>
          </div>
        </section>
      ) : null}

      {targets.length > 0 ? (
        <section className="surface-card file-target-card">
          <div className="card-heading">
            <h3>{label(locale, "file.page.target.title")}</h3>
            <div className="file-target-tools">
              <button
                className="icon-button file-transfers-trigger"
                type="button"
                onClick={() => setTransfersOpen(true)}
                aria-label={label(locale, "file.page.transfers.title")}
                title={label(locale, "file.page.transfers.title")}
              >
                <ArrowLeftRight size={17} />
                <span className="sr-only">
                  {label(locale, "file.page.transfers.title")}
                </span>
                {activeTransfers > 0 ? (
                  <span className="file-transfers-badge">{activeTransfers}</span>
                ) : null}
              </button>
              <HardDrive size={18} />
            </div>
          </div>
          <div className="file-target-pickers">
            <label className="form-field">
              <span>{label(locale, "file.page.network.label")}</span>
              <select
                value={activeNetwork}
                onChange={(event) => {
                  const next = event.target.value;
                  setNetworkFilter(next);
                  const first = targets.find(
                    (target) => target.network_name === next,
                  );
                  if (first) selectTarget(targetKey(first));
                }}
              >
                {networkNames.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </label>
            <label className="form-field">
              <span>{label(locale, "file.page.target.label")}</span>
              <select
                value={selectedTargetKey}
                onChange={(event) => selectTarget(event.target.value)}
              >
                {visibleTargets.map((target) => (
                  <option key={targetKey(target)} value={targetKey(target)}>
                    {peerLabel(target)}
                    {shareLabel(target)}
                  </option>
                ))}
              </select>
            </label>
          </div>
          {selectedTarget ? (
            <p className="file-target-summary">
              {peerLabel(selectedTarget)} · {selectedTarget.network_name}
            </p>
          ) : null}
        </section>
      ) : null}

      {selectedTarget ? (
        <section
          className="surface-card file-browser"
          aria-labelledby="file-browser-title"
        >
          <div className="card-heading file-browser-heading">
            <div>
              <h3 id="file-browser-title">
                {label(locale, "file.page.directory.title")}
              </h3>
              <p>{label(locale, "file.page.directory.detail")}</p>
            </div>
            <button
              className="icon-button"
              type="button"
              onClick={refreshDirectory}
              disabled={directoryState === "loading"}
            >
              <RefreshCw
                className={directoryState === "loading" ? "spin" : ""}
                size={16}
              />
              <span className="sr-only">
                {label(locale, "file.page.refresh")}
              </span>
            </button>
          </div>

          <div className="file-browser-toolbar">
            <button
              className="secondary-button"
              type="button"
              onClick={() =>
                navigateDirectory(
                  directoryPath.split("/").slice(0, -1).join("/"),
                )
              }
              disabled={!directoryPath}
            >
              <ArrowLeft size={15} />
              {label(locale, "file.page.up")}
            </button>
            <nav
              className="file-breadcrumb"
              aria-label={label(locale, "file.page.breadcrumb")}
            >
              <button
                type="button"
                onClick={() => navigateDirectory("")}
                aria-current={!directoryPath ? "page" : undefined}
              >
                {label(locale, "file.page.root")}
              </button>
              {segments.map((segment, index) => (
                <span key={segment.path}>
                  <span aria-hidden="true">/</span>
                  <button
                    type="button"
                    onClick={() => navigateDirectory(segment.path)}
                    aria-current={
                      index === segments.length - 1 ? "page" : undefined
                    }
                  >
                    {segment.name}
                  </button>
                </span>
              ))}
            </nav>
            <button
              className="secondary-button"
              type="button"
              onClick={() => openOperationDialog({ kind: "create_directory" })}
              disabled={directoryState !== "ready" || operationBusy}
            >
              <FolderPlus size={15} />
              {label(locale, "file.page.create_directory")}
            </button>
          </div>

          {operationNotice ? <p className="form-success" role="status">{operationNotice}</p> : null}
          {operationError ? (
            <div className="file-inline-error" role="alert">
              <strong>{label(locale, operationError.titleKey)}</strong>
              <span>{operationError.detail}</span>
            </div>
          ) : null}

          {listing && ((listing.entries.length > 0) || filter) ? (
            <label className="file-directory-filter">
              <Search size={16} aria-hidden="true" />
              <input type="search" value={directoryFilter}
                onChange={(event) => setDirectoryFilter(event.target.value)}
                aria-label={label(locale, "file.page.directory.filter")}
                placeholder={label(locale, "file.page.directory.filter")} />
            </label>
          ) : null}
          <div className="file-upload-row">
            <label className="file-picker">
              <Upload size={15} />
              <span>
                {uploadFile?.name ?? label(locale, "file.page.choose_file")}
              </span>
              <input
                ref={uploadInputRef}
                type="file"
                onChange={(event: ChangeEvent<HTMLInputElement>) => {
                  setUploadFile(event.target.files?.[0] ?? null);
                  setUploadNotice(null);
                  setUploadError(null);
                }}
                disabled={uploading}
              />
            </label>
            <button
              className="primary-button"
              type="button"
              onClick={() => void uploadSelectedFile()}
              disabled={!uploadFile || uploading}
            >
              {uploading ? (
                <LoaderCircle className="spin" size={16} />
              ) : (
                <ArrowUpFromLine size={16} />
              )}
              {uploading
                ? label(locale, "file.page.uploading")
                : label(locale, "file.page.upload")}
            </button>
          </div>
          <p className="field-help">
            {tr(locale, "file.page.upload_limit", {
              limit: formatBytes(locale, MAX_WEB_FILE_BYTES),
            })}
          </p>

          {uploadNotice ? (
            <p className="form-success" role="status">
              {uploadNotice}
            </p>
          ) : null}
          {uploadError ? (
            <div className="file-inline-error" role="alert">
              <strong>{label(locale, uploadError.titleKey)}</strong>
              <span>{uploadError.detail}</span>
            </div>
          ) : null}
          {downloadError ? (
            <div className="file-inline-error" role="alert">
              <strong>{label(locale, downloadError.titleKey)}</strong>
              <span>{downloadError.detail}</span>
            </div>
          ) : null}

          {directoryState === "loading" ? (
            <div className="loading-panel" role="status">
              <LoaderCircle className="spin" size={18} />
              <div>
                <strong>{label(locale, "file.page.directory.loading")}</strong>
                <p>{label(locale, "file.page.directory.loading_detail")}</p>
              </div>
            </div>
          ) : null}
          {directoryState === "error"
            ? fileStatusMessage(locale, directoryState, directoryError)
            : null}
          {directoryState === "ready" &&
          entries.length === 0 &&
          !directoryError ? (
            <div
              className="file-directory-empty"
            >
              <FolderOpen size={24} />
              <div>
                <strong>{label(locale, filter ? "file.page.directory.no_matches" : "file.page.directory.empty")}</strong>
                <p>{label(locale, filter && listing?.truncated ? "file.page.directory.filter_partial" : filter ? "file.page.directory.clear_filter" : "file.page.directory.empty_detail")}</p>
              </div>
            </div>
          ) : null}

          {entries.length > 0 ? (
            <div className="table-shell file-table-shell">
              <table>
                <thead>
                  <tr>
                    <th>{label(locale, "file.page.table.name")}</th>
                    <th>{label(locale, "file.page.table.size")}</th>
                    <th>{label(locale, "file.page.table.modified")}</th>
                    <th>
                      <span className="sr-only">
                        {label(locale, "file.page.table.actions")}
                      </span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {entries.map((entry) => {
                    const name = entryName(entry.path);
                    return (
                      <tr key={entry.path} data-file-path={entry.path}>
                        <td className="file-entry-primary">
                          <button
                            className="file-entry-name"
                            type="button"
                            onClick={() => {
                              if (entry.is_directory) {
                                navigateDirectory(entry.path);
                                setUploadNotice(null);
                                setUploadError(null);
                                setDownloadError(null);
                              }
                            }}
                            disabled={!entry.is_directory}
                          >
                            {entry.is_directory ? (
                              <Folder size={16} />
                            ) : (
                              <FileIcon size={16} />
                            )}
                            <span>{name}</span>
                          </button>
                        </td>
                        <td className="file-entry-size" data-label={label(locale, "file.page.table.size")}>
                          {entry.is_directory
                            ? label(locale, "file.page.folder")
                            : formatBytes(locale, entry.size)}
                        </td>
                        <td className="file-entry-modified" data-label={label(locale, "file.page.table.modified")}>
                          {entry.modified_at_unix_ms
                            ? formatTimestamp(locale, entry.modified_at_unix_ms)
                            : label(locale, "common.unknown")}
                        </td>
                        <td className="file-entry-controls">
                          <div className="file-entry-actions">
                            {!entry.is_directory ? (
                              <button
                                className="secondary-button file-row-action"
                                type="button"
                                onClick={() => void downloadEntry(entry)}
                                disabled={
                                  downloadingPath !== null ||
                                  entry.size > MAX_WEB_FILE_BYTES ||
                                  operationBusy
                                }
                                data-file-action="download"
                                aria-label={tr(locale, "file.page.download_aria", { name })}
                              >
                                {downloadingPath === entry.path ? (
                                  <LoaderCircle className="spin" size={15} />
                                ) : (
                                  <ArrowDownToLine size={15} />
                                )}
                                {downloadingPath === entry.path
                                  ? label(locale, "file.page.downloading")
                                  : label(locale, "file.page.download")}
                              </button>
                            ) : null}
                            <button
                              className="secondary-button file-row-action"
                              type="button"
                              onClick={() => openOperationDialog({ kind: "rename", entry })}
                              disabled={operationBusy}
                              data-file-action="rename"
                              aria-label={tr(locale, "file.page.rename_aria", { name })}
                              title={label(locale, "file.page.rename")}
                            >
                              <Pencil size={15} />
                              {label(locale, "file.page.rename")}
                            </button>
                            <button
                              className="danger-button file-row-action"
                              type="button"
                              onClick={() => openOperationDialog({ kind: "delete", entry })}
                              disabled={operationBusy}
                              data-file-action="delete"
                              aria-label={tr(locale, "file.page.delete_aria", { name })}
                              title={label(locale, "file.page.delete")}
                            >
                              <Trash2 size={15} />
                              {label(locale, "file.page.delete")}
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : null}

          {listing?.next_cursor ? (
            <button
              className="secondary-button file-load-more"
              type="button"
              onClick={() => void loadMore()}
              disabled={loadingMore}
            >
              {loadingMore ? (
                <LoaderCircle className="spin" size={15} />
              ) : (
                <Folder size={15} />
              )}
              {loadingMore
                ? label(locale, "file.page.loading")
                : label(locale, "file.page.load_more")}
            </button>
          ) : null}
        </section>
      ) : null}

      {!restricted ? (
        <Dialog.Root open={transfersOpen} onOpenChange={setTransfersOpen}>
          {transfersOpen ? (
            <Dialog.Portal>
              <Dialog.Overlay className="dialog-overlay" />
              <Dialog.Content className="dialog-content file-transfers-dialog">
                <div className="card-heading file-transfers-heading">
                  <div>
                    <Dialog.Title asChild>
                      <h3 id="file-transfers-title">
                        {label(locale, "file.page.transfers.title")}
                      </h3>
                    </Dialog.Title>
                    <p>
                      {tr(locale, "file.page.transfers.detail", {
                        active: activeTransfers,
                      })}
                    </p>
                  </div>
                  <div className="file-transfers-tools">
                    <button
                      className="icon-button"
                      type="button"
                      onClick={refreshTransfers}
                      disabled={transfersState === "loading"}
                    >
                      <RefreshCw
                        className={transfersState === "loading" ? "spin" : ""}
                        size={16}
                      />
                      <span className="sr-only">
                        {label(locale, "file.page.refresh")}
                      </span>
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

        {fileStatusMessage(locale, transfersState, transfersError)}
        {transfersState === "ready" &&
        transfers.length === 0 &&
        !transfersError ? (
          <div
            className="file-directory-empty"
          >
            <ArrowDownToLine size={24} />
            <div>
              <strong>{label(locale, "file.page.transfers.empty")}</strong>
              <p>{label(locale, "file.page.transfers.empty_detail")}</p>
            </div>
          </div>
        ) : null}

        {transfers.length > 0 ? (
          <div className="file-transfer-list">
            {transfers.map((status) => {
              const paused = status.state === "paused";
              const canPause =
                status.state === "active" || status.state === "queued";
              const terminal = !isActiveTransfer(status);
              const busyPrefix = `${status.transfer_id}\u0000${status.operation_id}\u0000`;
              const busy = controlBusy?.startsWith(busyPrefix) ?? false;
              const progress = transferProgress(status);
              return (
                <article
                  className="file-transfer-card"
                  key={`${status.transfer_id}:${status.operation_id}`}
                >
                  <div className="file-transfer-heading">
                    <div>
                      {status.direction === "upload" ? (
                        <ArrowUpFromLine size={17} />
                      ) : (
                        <ArrowDownToLine size={17} />
                      )}
                      <strong>
                        {label(
                          locale,
                          `file.page.transfer.direction.${status.direction}`,
                        )}
                      </strong>
                    </div>
                    <span
                      className={`status-pill ${transferStateTone(status.state)}`}
                    >
                      {label(locale, transferStateKey(status.state))}
                    </span>
                  </div>
                  <div className="file-transfer-progress">
                    <progress
                      max={100}
                      value={progress}
                      aria-label={tr(
                        locale,
                        "file.page.transfer.progress_aria",
                        {
                          direction: label(
                            locale,
                            `file.page.transfer.direction.${status.direction}`,
                          ),
                        },
                      )}
                    />
                    <span>
                      {tr(locale, "file.page.transfer.progress", {
                        transferred: formatBytes(
                          locale,
                          status.transferred_bytes,
                        ),
                        total: formatBytes(locale, status.total_bytes),
                      })}
                    </span>
                  </div>
                  <dl className="file-transfer-meta">
                    <div>
                      <dt>{label(locale, "file.page.transfer.updated")}</dt>
                      <dd>
                        {formatTimestamp(locale, status.updated_at_unix_ms)}
                      </dd>
                    </div>
                  </dl>
                  {!terminal ? (
                    <div className="file-transfer-actions">
                      {canPause ? (
                        <button
                          className="secondary-button"
                          type="button"
                          onClick={() => void controlTransfer(status, "pause")}
                          disabled={busy}
                        >
                          {busy ? (
                            <LoaderCircle className="spin" size={15} />
                          ) : (
                            <Pause size={15} />
                          )}
                          {label(locale, "file.page.pause")}
                        </button>
                      ) : null}
                      {paused ? (
                        <button
                          className="secondary-button"
                          type="button"
                          onClick={() => void controlTransfer(status, "resume")}
                          disabled={busy}
                        >
                          {busy ? (
                            <LoaderCircle className="spin" size={15} />
                          ) : (
                            <Play size={15} />
                          )}
                          {label(locale, "file.page.resume")}
                        </button>
                      ) : null}
                      <button
                        className="danger-button"
                        type="button"
                        onClick={() => void controlTransfer(status, "cancel")}
                        disabled={busy}
                      >
                        {busy ? (
                          <LoaderCircle className="spin" size={15} />
                        ) : (
                          <Trash2 size={15} />
                        )}
                        {label(locale, "file.page.cancel")}
                      </button>
                    </div>
                  ) : null}
                </article>
              );
            })}
              </div>
            ) : null}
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
                <div className="file-inline-error" role="alert">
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
