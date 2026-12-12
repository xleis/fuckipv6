import * as Dialog from "@radix-ui/react-dialog";
import {
  useMutation,
  useQuery,
  useQueryClient,
  type QueryClient,
} from "@tanstack/react-query";
import {
  AlertCircle,
  Activity,
  DoorOpen,
  FileText,
  FolderOpen,
  Globe2,
  KeyRound,
  LoaderCircle,
  Menu,
  Network as NetworkIcon,
  MessageCircle,
  RadioTower,
  RefreshCw,
  RotateCcw,
  Route,
  Search as SearchIcon,
  ServerCog,
  Settings as SettingsIcon,
  Wifi,
  Waypoints,
  X,
} from "lucide-react";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type JSX,
} from "react";
import type {
  NodeApiCommandResponse,
  NodeCommandHttpRequest,
  NodeCommandOutcome,
  NodeDiagnosticsSnapshot,
  NodeOperationSnapshot,
  NodeWsMessage,
  NodeSnapshot,
  NodeUiAction,
  NodeUiManifest,
  NodeUiPage,
} from "../../contracts/typescript/node-contract-v1";
import {
  AuthenticationError,
  ContractError,
  cancelOperation,
  HttpError,
  ReauthenticationRequiredError,
  loadManifest,
  loadSnapshot,
  newIdempotencyKey,
  nextRequestId,
  NodeReadTimeoutError,
  normalizeSnapshot,
  sendCommand,
  waitForOperation,
} from "./api/client";
import {
  loadLanguagePreference,
  loadOwnerSession,
  loginWithPassword,
  logoutOwnerSession,
  reauthenticateWithPassword,
  ownerPasswordErrorKey,
  SESSION_QUERY_KEY,
  type OwnerSession,
  saveLanguagePreference,
  type LanguagePreference,
} from "./api/session";
import {
  downloadOwnerAuditExport,
  requestOwnerAuditExport,
  type RelayAuditExportReceipt,
  type RelayAuditExportRequest,
} from "./api/owner-audit";
import { createCoalescedTask } from "./coalesced-task";
import { isMeasuringNetwork, OVERVIEW_IDLE_REFRESH_MS } from "./overview-telemetry";
import {
  NAVIGATION_MODULES,
  availableNavigationModules,
  navigationModuleForPage,
  desktopPages,
} from "./navigation";
import {
  ActionPanel,
  OperationStatusCard,
  type ActionSubmission,
} from "./components/action-panel";
import {
  ConfigurationWorkflow,
  type ConfigurationDraftMemo,
} from "./components/configuration-workflow";
import { CONFIGURATION_ACTION_IDS } from "./settings";
import { networkManagerActionVisible } from "./members";
import { isNetworkDetailPage, knownNetworkNames, networkActionTarget, networkActionVisible, networkContext, networkDetailPages, NETWORK_DETAIL, pinNetworkLifecycleCommand, scopedNetworkSnapshot } from "./network-workspace";
import { PageContent } from "./components/page-content";
import {
  POLICY_ACTION_IDS,
  PolicyWorkflow,
  type PolicyDraftMemo,
} from "./components/policy-workflow";
import { StateNotice } from "./components/state-notice";
import {
  TRAFFIC_POLICY_ACTION_IDS,
  TrafficRoutingWorkflow,
  type TrafficPolicyDraftMemo,
} from "./components/traffic-routing-workflow";
import {
  commandEnvelope,
  defaultNetworkName,
  label,
  operationStateIsTerminal,
  primaryStatus,
  trafficProtectionStatus,
  validateCommandOutcome,
  validateSnapshot,
  type ActionValues,
} from "./contract/invariants";
import {
  interactionBlockReason,
  pageStateSignals,
  pageUnsupported,
  primaryPageState,
} from "./state-matrix";
import {
  searchElementId,
  searchKindKey,
  searchNodeSnapshot,
  type SearchResult,
} from "./search";

type ModuleDefinition = {
  id: string;
  labelKey: string;
  defaultPageId: string;
  pages: string[];
  secondaryPageIds: string[];
  icon: typeof Globe2;
};

const MODULE_ICONS: Record<string, typeof Globe2> = {
  overview: Globe2,
  nodes: ServerCog,
  features: Wifi,
  networks: NetworkIcon,
  routing: Route,
  settings: SettingsIcon,
};

const PAGE_ICONS: Record<string, typeof Globe2> = {
  overview: Globe2,
  node_runtime: ServerCog,
  identity: KeyRound,
  logs: FileText,
  mesh_network: NetworkIcon,
  exit_node: DoorOpen,
  message: MessageCircle,
  files: FolderOpen,
  relay: RadioTower,
  routing: Route,
  mesh_dns: ServerCog,
  traffic: Activity,
  settings: SettingsIcon,
  configuration: NetworkIcon,
};

const MODULES: ModuleDefinition[] = NAVIGATION_MODULES.map(
  (module) => ({
    id: module.id,
    labelKey: module.labelKey,
    defaultPageId: module.defaultPageId,
    pages: module.pageIds,
    secondaryPageIds: module.secondaryPageIds,
    icon: MODULE_ICONS[module.id] ?? Globe2,
  }),
);

const LANGUAGE_QUERY_KEY = ["language-preference"] as const;
const MANIFEST_QUERY_KEY = ["node-manifest", 1] as const;
const SNAPSHOT_QUERY_KEY = ["node-snapshot", 1] as const;
const EVENT_FALLBACK_REFRESH_MS = 5_000;
const INITIAL_READ_RETRY_DELAY_MS = 250;

const NETWORK_LIFECYCLE = new Set(["start_networks", "stop_networks", "restart_networks"]);

function actionIsReadOnly(id: string): boolean {
  return id !== "refresh_discovery_index" && id !== "retry_discovery_index" &&
    /^(get|list|probe|refresh|test|preview|export)_/.test(id);
}

function operationResourceKey(action: NodeUiAction, network: string | null): string {
  const id = action.id;
  if (actionIsReadOnly(id)) {
    return `read:${id}:${network ?? "local"}`;
  }
  if (POLICY_ACTION_IDS.has(id)) return `access:${network ?? "local"}`;
  if (TRAFFIC_POLICY_ACTION_IDS.has(id) || id === "update_routing") return "traffic";
  if (["rotate_node_identity", "set_node_display_name"].includes(id)) return "identity";
  if (["start_node", "stop_node", "restart_node", "shutdown_node", "cleanup_node_residuals", "rebuild_tun"].includes(id)) return "runtime";
  if (CONFIGURATION_ACTION_IDS.has(id)) return "configuration";
  if (network) return `network:${network}`;
  if (NETWORK_LIFECYCLE.has(id)) return "networks";
  return `write:${id}`;
}

type OperationScope = {
  pageId: string;
  network: string | null;
  lifecycleNetwork: string | null;
};

type TrackedOperation = {
  scope: OperationScope;
  resourceKey: string;
  action: NodeUiAction;
  values: ActionValues;
  operation: NodeOperationSnapshot;
  fingerprint: string;
  followUpNeeded: boolean;
};

type RequestedActionMemo = {
  requestId: number;
  actionId: string;
  values?: ActionValues;
};

type UiSessionMemo = {
  pageId: string;
  selectedNetwork: string;
  searchQuery: string;
  requestedAction: RequestedActionMemo | null;
  configurationDraft: ConfigurationDraftMemo | null;
  policyDraft: PolicyDraftMemo | null;
  networkPolicyDraft: { id: string; value: PolicyDraftMemo } | null;
  trafficPolicyDraft: TrafficPolicyDraftMemo | null;
};

const EMPTY_UI_SESSION: UiSessionMemo = {
  pageId: "",
  selectedNetwork: "",
  searchQuery: "",
  requestedAction: null,
  configurationDraft: null,
  policyDraft: null,
  networkPolicyDraft: null,
  trafficPolicyDraft: null,
};

function errorMessage(locale: Locale): string {
  return label(locale, "common.operation_failed_generic");
}

function isControlMaintenance(error: unknown): boolean {
  return error instanceof HttpError && error.status === 503;
}

function retryInitialNodeRead(attempt: number, error: unknown): boolean {
  return attempt < 2 && (
    error instanceof TypeError ||
    (error instanceof HttpError && (error.status === 502 || error.status === 503))
  );
}

function nodeReadError(locale: Locale, error: unknown): string {
  if (error instanceof NodeReadTimeoutError || (error instanceof HttpError && error.status === 504)) {
    return label(locale, "state.error.read_timeout");
  }
  return errorMessage(locale);
}

function moduleForPage(
  pageId: string,
  modules: readonly ModuleDefinition[] = MODULES,
): ModuleDefinition {
  const contract = navigationModuleForPage(pageId);
  return modules.find((module) => module.id === contract.id) ?? modules[0] ?? MODULES[0];
}

function resolveLocale(preference: LanguagePreference | undefined): Locale {
  const runtime = window.FuckIPV6I18n;
  if (!runtime) return "zh-CN";
  return runtime.resolveLocale(preference ?? "system", navigator.language);
}

type NodeEventState = {
  live: boolean;
  interruptedAt: number | null;
};

const INITIAL_EVENT_STATE: NodeEventState = { live: false, interruptedAt: null };

type ReauthenticationAttempt = {
  retry(): Promise<unknown>;
  resolve(value: unknown): void;
  reject(error: unknown): void;
};

type NavigationLayout = "mobile" | "compact" | "desktop";

function navigationLayoutForWidth(width: number): NavigationLayout {
  if (width < 600) return "mobile";
  if (width < 1024) return "compact";
  return "desktop";
}

function currentNavigationLayout(): NavigationLayout {
  const width =
    document.documentElement.clientWidth || window.innerWidth || 1024;
  return navigationLayoutForWidth(width);
}

function useNavigationLayout(): NavigationLayout {
  const [layout, setLayout] = useState(currentNavigationLayout);
  useEffect(() => {
    const update = () => setLayout(currentNavigationLayout());
    window.addEventListener("resize", update);
    window.visualViewport?.addEventListener("resize", update);
    return () => {
      window.removeEventListener("resize", update);
      window.visualViewport?.removeEventListener("resize", update);
    };
  }, []);
  return layout;
}

function useNodeEvents(
  authenticated: boolean,
  queryClient: QueryClient,
): NodeEventState {
  const [state, setState] = useState(INITIAL_EVENT_STATE);
  const [previousAuthentication, setPreviousAuthentication] = useState(authenticated);
  if (authenticated !== previousAuthentication) {
    setPreviousAuthentication(authenticated);
    setState(INITIAL_EVENT_STATE);
  }

  useEffect(() => {
    if (!authenticated) return;
    let socket: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let stopped = false;
    let interruptedAt: number | null = null;
    let wantedRevision = 0;
    let interrupted = false;
    let refreshing = false;
    const invalidateSnapshot = createCoalescedTask(() => {
      const current = queryClient.getQueryData<NodeSnapshot>(SNAPSHOT_QUERY_KEY);
      if (refreshing || (!interrupted && current && current.revision >= wantedRevision)) return;
      const requestedRevision = wantedRevision;
      interrupted = false;
      refreshing = true;
      void queryClient.invalidateQueries({ queryKey: SNAPSHOT_QUERY_KEY }, { cancelRefetch: false }).finally(() => {
        refreshing = false;
        if (interrupted || wantedRevision > requestedRevision) invalidateSnapshot.schedule();
      });
    }, 150);

    const markLive = () => {
      const recoveredAt = interruptedAt;
      setState((current) => current.live ? current : { live: true, interruptedAt: recoveredAt });
      interruptedAt = null;
    };

    const queueResync = () => {
      if (interruptedAt !== null) return;
      interruptedAt = Date.now();
      interrupted = true;
      setState({ live: false, interruptedAt });
      invalidateSnapshot.schedule();
    };

    function receive(raw: string): void {
      const message = JSON.parse(raw) as NodeWsMessage;
      if (message?.schema_version !== 1) {
        queueResync();
        return;
      }
      switch (message.type) {
        case "snapshot":
        case "resync": {
          const snapshot = normalizeSnapshot(validateSnapshot(message.snapshot));
          wantedRevision = snapshot.revision;
          interrupted = false;
          // Restore the query before publishing the live state so the
          // cancelled HTTP read cannot replace it with an error.
          void queryClient.cancelQueries({ queryKey: SNAPSHOT_QUERY_KEY });
          queryClient.setQueryData(SNAPSHOT_QUERY_KEY, snapshot);
          markLive();
          break;
        }
        case "event": {
          const { kind, snapshot_revision } = message.event;
          markLive();
          if (kind.type === "command_completed" || kind.type === "operation_changed") break;
          wantedRevision = Math.max(wantedRevision, snapshot_revision);
          invalidateSnapshot.schedule();
          break;
        }
        default:
          queueResync();
      }
    }

    const connect = () => {
      if (stopped) return;
      const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      const connection = new WebSocket(
        `${protocol}//${window.location.host}/api/node/events?schema_version=1`,
      );
      socket = connection;
      connection.addEventListener("message", (event) => {
        if (stopped || socket !== connection) return;
        try {
          receive(String(event.data));
        } catch {
          queueResync();
        }
      });
      connection.addEventListener("close", () => {
        if (stopped || socket !== connection) return;
        socket = null;
        queueResync();
        reconnectTimer = window.setTimeout(connect, 2_000);
      });
      connection.addEventListener("error", () => connection.close());
    };

    connect();
    return () => {
      stopped = true;
      invalidateSnapshot.dispose();
      if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
      socket?.close();
    };
  }, [authenticated, queryClient]);

  return state;
}

function useBrowserOnline(): boolean {
  const [online, setOnline] = useState(() => navigator.onLine);
  useEffect(() => {
    const update = () => setOnline(navigator.onLine);
    window.addEventListener("online", update);
    window.addEventListener("offline", update);
    return () => {
      window.removeEventListener("online", update);
      window.removeEventListener("offline", update);
    };
  }, []);
  return online;
}

function LoadingScreen({ locale }: { locale: Locale }): JSX.Element {
  return (
    <main className="centered-shell" aria-busy="true">
      <div className="loading-mark">
        <LoaderCircle className="spin" size={30} />
      </div>
      <h1>{label(locale, "owner_auth.session.checking")}</h1>
    </main>
  );
}

function NavigationPanel({
  locale,
  activeModuleId,
  activePageId,
  pages = [],
  onSelectPage,
  modules = MODULES,
  disabled = false,
  drawer = false,
  footer,
  onSelect,
  onClose,
}: {
  locale: Locale;
  activeModuleId?: string;
  activePageId?: string;
  pages?: readonly NodeUiPage[];
  onSelectPage?(pageId: string): void;
  modules?: readonly ModuleDefinition[];
  disabled?: boolean;
  drawer?: boolean;
  footer?: JSX.Element;
  onSelect?(module: ModuleDefinition): void;
  onClose?(): void;
}): JSX.Element {
  return (
    <aside
      className={drawer ? "primary-nav drawer" : "primary-nav"}
      data-ui-region="sidebar"
      data-open={drawer ? "true" : undefined}
      aria-label={label(locale, "common.main_navigation")}
      role={drawer ? "dialog" : undefined}
      aria-modal={drawer ? "true" : undefined}
    >
      <div className="brand-lockup">
        <div className="brand-mark">
          <Waypoints size={21} aria-hidden="true" />
        </div>
        <div>
          <span>fuckipv6</span>
        </div>
        {drawer ? (
          <button
            className="icon-button nav-close-button"
            type="button"
            autoFocus
            aria-label={label(locale, "common.close_drawer")}
            onClick={onClose}
          >
            <X size={17} />
          </button>
        ) : null}
      </div>
      <nav
        className="module-list"
        aria-label={label(locale, "common.main_navigation")}
      >
        {modules.map((module) => {
          if (module.id === "features" && pages.length > 0) {
            return (
              <div className="module-group module-feature-group" key={module.id}>
                <span className="module-group-label" id="network-features-label">
                  {label(locale, module.labelKey)}
                </span>
                <div className="module-feature-list" role="group" aria-labelledby="network-features-label">
                  {module.pages.map((id) => {
                    const page = pages.find((candidate) => candidate.id === id);
                    if (!page) return null;
                    const Icon = PAGE_ICONS[id] ?? Globe2;
                    const selected = id === activePageId;
                    return (
                      <button
                        key={id}
                        type="button"
                        className={selected ? "module-button selected" : "module-button"}
                        data-page-id={id}
                        aria-label={label(locale, page.nav_label_key)}
                        aria-current={selected ? "page" : undefined}
                        disabled={disabled}
                        onClick={() => {
                          onSelectPage?.(id);
                          onClose?.();
                        }}
                      >
                        <Icon size={19} aria-hidden="true" />
                        <span>{label(locale, page.nav_label_key)}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            );
          }
          const Icon = module.icon;
          const selected = module.id === activeModuleId;
          return (
            <div className="module-group" key={module.id}>
              <button
                type="button"
                className={selected ? "module-button selected" : "module-button"}
                aria-label={label(locale, module.labelKey)}
                aria-current={selected ? "page" : undefined}
                disabled={disabled}
                onClick={() => onSelect?.(module)}
              >
                <Icon size={19} />
                <span>{label(locale, module.labelKey)}</span>
              </button>
            </div>
          );
        })}
      </nav>
      {footer ? <div className="nav-footer">{footer}</div> : null}
    </aside>
  );
}

function NavigationDrawer({
  open,
  locale,
  activeModuleId,
  activePageId,
  pages = [],
  onSelectPage,
  modules = MODULES,
  disabled = false,
  footer,
  onSelect,
  onClose,
}: {
  open: boolean;
  locale: Locale;
  activeModuleId?: string;
  activePageId?: string;
  pages?: readonly NodeUiPage[];
  onSelectPage?(pageId: string): void;
  modules?: readonly ModuleDefinition[];
  disabled?: boolean;
  footer?: JSX.Element;
  onSelect(module: ModuleDefinition): void;
  onClose(): void;
}): JSX.Element | null {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [onClose, open]);

  if (!open) return null;
  return (
    <>
      <button
        className="navigation-backdrop"
        type="button"
        tabIndex={-1}
        aria-hidden="true"
        onClick={onClose}
      />
      <NavigationPanel
        locale={locale}
        activeModuleId={activeModuleId}
        activePageId={activePageId}
        pages={pages}
        onSelectPage={onSelectPage}
        modules={modules}
        disabled={disabled}
        drawer
        footer={footer}
        onSelect={onSelect}
        onClose={onClose}
      />
    </>
  );
}

function PageSwitcher({
  locale,
  pages,
  activePageId,
  onSelect,
}: {
  locale: Locale;
  pages: NodeUiPage[];
  activePageId?: string;
  onSelect(pageId: string): void;
}): JSX.Element | null {
  if (pages.length < 2) return null;
  return (
    <nav className="page-tabs" aria-label={label(locale, "common.navigation")}>
      {pages.map((page) => {
        const Icon = PAGE_ICONS[page.id] ?? Globe2;
        const selected = page.id === activePageId;
        return (
          <button
            key={page.id}
            className={selected ? "page-tab selected" : "page-tab"}
            type="button"
            aria-label={label(locale, page.nav_label_key)}
            data-page-id={page.id}
            aria-current={selected ? "page" : undefined}
            onClick={() => onSelect(page.id)}
          >
            <Icon size={16} aria-hidden="true" />
            <span>{label(locale, page.nav_label_key)}</span>
          </button>
        );
      })}
    </nav>
  );
}

function BottomNavigation({
  locale,
  activeModuleId,
  modules = MODULES,
  disabled = false,
  onSelect,
}: {
  locale: Locale;
  activeModuleId?: string;
  modules?: readonly ModuleDefinition[];
  disabled?: boolean;
  onSelect?(module: ModuleDefinition): void;
}): JSX.Element {
  return (
    <nav
      className="bottom-navigation"
      data-ui-region="sidebar"
      aria-label={label(locale, "common.main_navigation")}
    >
      {modules.map((module) => {
        const Icon = module.icon;
        const selected = module.id === activeModuleId;
        return (
          <button
            key={module.id}
            type="button"
            className="bottom-navigation-item"
            aria-current={selected ? "page" : undefined}
            aria-label={label(locale, module.labelKey)}
            disabled={disabled}
            onClick={() => onSelect?.(module)}
          >
            <Icon size={20} />
            <span>{label(locale, module.labelKey)}</span>
          </button>
        );
      })}
    </nav>
  );
}

function AuthenticatedLoadingShell({ locale }: { locale: Locale }): JSX.Element {
  const navigationLayout = useNavigationLayout();
  const [navigationDrawerOpen, setNavigationDrawerOpen] = useState(false);
  const closeNavigationDrawer = useCallback(
    () => setNavigationDrawerOpen(false),
    [],
  );
  const navigationFooter = (
    <>
      <span>{label(locale, "state.initial_loading.title")}</span>
      <span className="stale-indicator active">
        <span aria-hidden="true" /> {label(locale, "state.refreshing.title")}
      </span>
    </>
  );

  return (
    <div
      className="app-shell"
      data-navigation-mode={navigationLayout}
      aria-busy="true"
    >
      <a className="skip-link" href="#page-content">
        {label(locale, "common.skip_content")}
      </a>
      {navigationLayout === "mobile" ? (
        <BottomNavigation locale={locale} disabled />
      ) : null}
      {navigationLayout === "desktop" ? (
        <NavigationPanel
          locale={locale}
          disabled
          footer={navigationFooter}
        />
      ) : null}
      <NavigationDrawer
        open={navigationLayout === "compact" && navigationDrawerOpen}
        locale={locale}
        disabled
        footer={navigationFooter}
        onSelect={() => undefined}
        onClose={closeNavigationDrawer}
      />

      <div className="app-main">
        <header className="global-bar" data-ui-region="topbar">
          {navigationLayout === "compact" ? (
            <button
              className="icon-button navigation-drawer-trigger"
              type="button"
              aria-label={label(locale, "common.open_navigation")}
              aria-expanded={navigationDrawerOpen}
              onClick={() => setNavigationDrawerOpen(true)}
            >
              <Menu size={18} />
            </button>
          ) : null}
          <div className="global-context">
            <div className="top-status warn" role="status">
              <LoaderCircle className="spin" size={17} />
              <div>
                <strong>{label(locale, "state.initial_loading.title")}</strong>

              </div>
            </div>
          </div>
          <label className="network-picker">
            <span>{label(locale, "common.current_network")}</span>
            <select disabled value="">
              <option value="">
                {label(locale, "state.initial_loading.title")}
              </option>
            </select>
          </label>
          <div className="global-actions">
            <button
              className="toolbar-button"
              type="button"
              disabled
              aria-label={label(locale, "common.language")}
            >
              <Globe2 size={16} />
            </button>
            <button
              className="icon-button"
              type="button"
              disabled
              aria-label={label(locale, "common.refresh")}
            >
              <RefreshCw className="spin" size={17} />
            </button>
          </div>
        </header>

        <div className="secondary-shell">
          <div className="local-toolbar">
            <div
              className="page-tabs"
              role="tablist"
              aria-label={label(locale, "common.page_sections")}
            >
              {MODULES.map((module) => (
                <button
                  key={module.id}
                  className="page-tab"
                  type="button"
                  role="tab"
                  aria-selected={false}
                  disabled
                >
                  {label(locale, module.labelKey)}
                </button>
              ))}
            </div>
            <div className="local-toolbar-actions">
              <span className="sync-badge" role="status">
                {label(locale, "state.initial_loading.title")}
              </span>
            </div>
          </div>
        </div>

        <main className="workspace" id="page-content" tabIndex={-1}>
          <section
            className="page-content authenticated-loading-content"
            data-ui-region="content"
            aria-label={label(locale, "state.initial_loading.title")}
          >
            <header className="page-heading">
              <div className="page-heading-icon">
                <LoaderCircle className="spin" size={20} />
              </div>
              <div>
                <h1>{label(locale, "state.initial_loading.title")}</h1>
              </div>
            </header>
            <div className="page-content-stack">
              <div className="loading-panel" role="status">
                <LoaderCircle className="spin" size={19} />
                <div>
                  <strong>
                    {label(locale, "state.initial_loading.title")}
                  </strong>

                </div>
              </div>
              <div className="loading-skeleton" aria-hidden="true">
                <div className="loading-skeleton-row">
                  <span />
                  <span />
                  <span />
                </div>
                <div className="loading-skeleton-block tall" />
                <div className="loading-skeleton-block" />
              </div>
            </div>
          </section>
        </main>
      </div>
    </div>
  );
}

function FatalScreen({
  locale,
  title,
  detail,
  onRetry,
}: {
  locale: Locale;
  title: string;
  detail: string;
  onRetry?: () => void;
}): JSX.Element {
  return (
    <main className="centered-shell">
      <div className="state-icon danger">
        <AlertCircle size={28} />
      </div>
      <h1>{title}</h1>
      <p>{detail}</p>
      {onRetry ? (
        <button className="primary-button" type="button" onClick={onRetry}>
          <RotateCcw size={16} /> {label(locale, "common.retry")}
        </button>
      ) : null}
    </main>
  );
}

function LoginScreen({ locale }: { locale: Locale }): JSX.Element {
  const queryClient = useQueryClient();
  const [password, setPassword] = useState("");
  const [pending, setPending] = useState(false);
  const [failure, setFailure] = useState("");

  return (
    <main className="auth-shell">
      <section className="auth-card" aria-labelledby="auth-title">
        <span className="auth-brand"><Waypoints size={22} aria-hidden="true" />fuckipv6</span>
        <h1 id="auth-title">{label(locale, "owner_auth.login.title")}</h1>
        {failure ? (
          <div className="inline-notice danger" role="alert">
            {failure}
          </div>
        ) : null}
        <form onSubmit={async (event) => {
          event.preventDefault();
          if (pending) return;
          setPending(true);
          setFailure("");
          try {
            const result = await loginWithPassword(password);
            queryClient.setQueryData(SESSION_QUERY_KEY, result);
            await Promise.all([
              queryClient.invalidateQueries({ queryKey: MANIFEST_QUERY_KEY }),
              queryClient.invalidateQueries({ queryKey: SNAPSHOT_QUERY_KEY }),
            ]);
          } catch (error) {
            setFailure(label(locale, ownerPasswordErrorKey(error)));
            void queryClient.invalidateQueries({ queryKey: SESSION_QUERY_KEY });
          } finally {
            setPassword("");
            setPending(false);
          }
        }}>
          <label className="form-field">
            <span>{label(locale, "owner_auth.password.label")}</span>
            <input type="password" autoComplete="current-password" value={password}
              onChange={(event) => setPassword(event.target.value)} required autoFocus />
          </label>
          <button className="primary-button auth-submit" type="submit" disabled={pending || !password}>
            <KeyRound size={16} />
            {label(locale, "owner_auth.password.login")}
          </button>
        </form>
      </section>
    </main>
  );
}

function TopStatus({
  snapshot,
  locale,
}: {
  snapshot: NodeSnapshot;
  locale: Locale;
}): JSX.Element {
  const status = primaryStatus(snapshot, locale);
  const traffic = trafficProtectionStatus(snapshot, locale);
  const healthy = status.id === "running";
  return (
    <div className="top-status-group">
      <div
        className={`top-status ${healthy ? "good" : status.id === "degraded" || status.id === "control_unavailable" ? "warn" : "bad"}`}
      >
        <span className="top-status-dot" aria-hidden="true" />
        <div>
          <strong>{status.label}</strong>
          {!healthy ? <span>{status.detail}</span> : null}
        </div>
      </div>
      <div
        className={`top-status traffic ${traffic.tone}`}
        aria-label={label(locale, "traffic.session.title")}
      >
        <span className="top-status-dot" aria-hidden="true" />
        <div>
          <strong>{traffic.label}</strong>
          {traffic.detail ? <span>{traffic.detail}</span> : null}
        </div>
      </div>
    </div>
  );
}

function AppShell({
  manifest,
  snapshot,
  locale,
  languagePreference,
  liveEvents,
  stale,
  browserOnline,
  lastAuthoritativeAt,
  nodeReadFailure,
  uiSession,
  onUiSessionChange,
  queryClient,
}: {
  manifest: NodeUiManifest;
  snapshot: NodeSnapshot;
  locale: Locale;
  languagePreference: LanguagePreference;
  liveEvents: boolean;
  stale: boolean;
  browserOnline: boolean;
  lastAuthoritativeAt: number | null;
  nodeReadFailure: unknown;
  uiSession: UiSessionMemo;
  onUiSessionChange(patch: Partial<UiSessionMemo>): void;
  queryClient: QueryClient;
}): JSX.Element {
  const messageSupport = useQuery({ queryKey: ["message-support"], staleTime: Infinity,
    queryFn: async () => { const response = await fetch("/api/v1/message/support"); return response.ok && await response.json() === true; }, retry: false });
  const pages = useMemo(() => desktopPages(manifest, messageSupport.data).filter((page) => {
    const kind = ({ files: "file", exit_node: "exit", relay: "relay" } as Record<string, string>)[page.id];
    return !kind || !snapshot.capabilities?.capabilities.some((capability) =>
      capability.kind === kind && capability.state === "unsupported",
    );
  }), [manifest, messageSupport.data, snapshot.capabilities]);
  const availableModules = useMemo(() => {
    const available = new Map(
      availableNavigationModules(pages).map((module) => [module.id, module]),
    );
    return MODULES.flatMap((module) => {
      const navigation = available.get(module.id);
      return navigation
        ? [{
            ...module,
            pages: navigation.pageIds,
            secondaryPageIds: navigation.secondaryPageIds,
          }]
        : [];
    });
  }, [pages]);
  const initialPage = pages.find((page) => page.id === "overview") ?? pages[0];
  const pageId = uiSession.pageId || (initialPage?.id ?? "overview");
  const selectedNetworkState = uiSession.selectedNetwork;
  const searchQuery = uiSession.searchQuery;
  const requestedAction = uiSession.requestedAction;
  const [pendingSubmissions, setPendingSubmissions] = useState<ReadonlySet<string>>(() => new Set());
  const [activityNotSaved, setActivityNotSaved] = useState(false);
  const [activeOperations, setActiveOperations] = useState<TrackedOperation[]>([]);
  const [recentDiagnostics, setRecentDiagnostics] =
    useState<NodeDiagnosticsSnapshot | null>(null);
  const [localPolicyExpanded, setLocalPolicyExpanded] = useState(false);
  const [manualRefreshPending, setManualRefreshPending] = useState(false);
  const navigationLayout = useNavigationLayout();
  const [navigationDrawerOpen, setNavigationDrawerOpen] = useState(false);
  const navigationTriggerRef = useRef<HTMLButtonElement>(null);
  const closeNavigationDrawer = useCallback(() => {
    setNavigationDrawerOpen(false);
    requestAnimationFrame(() => navigationTriggerRef.current?.focus());
  }, []);
  const unconfirmedSubmissions = useRef(new Map<string, { fingerprint: string; key: string }>());
  const operationWaits = useRef(new Map<string, { controller: AbortController; cancelled?: NodeOperationSnapshot }>());
  const inFlightResources = useRef(new Set<string>());
  const reauthenticationAttempts = useRef<ReauthenticationAttempt[]>([]);
  const [reauthenticationOpen, setReauthenticationOpen] = useState(false);
  const [reauthenticationPending, setReauthenticationPending] = useState(false);
  const [reauthenticationFailure, setReauthenticationFailure] = useState("");
  const [reauthenticationPassword, setReauthenticationPassword] = useState("");
  const ownerSession = queryClient.getQueryData<OwnerSession>(SESSION_QUERY_KEY);
  const desktopOsOwner = ownerSession?.desktop_os_owner === true;
  const passwordConfigured = !desktopOsOwner && ownerSession?.password_configured !== false;
  const requestedActionSequence = useRef(0);
  const setPageId = (value: string) => onUiSessionChange({ pageId: value });
  const setSelectedNetworkState = (value: string) =>
    onUiSessionChange({ selectedNetwork: value });
  const setSearchQuery = (value: string) =>
    onUiSessionChange({ searchQuery: value });
  const setRequestedAction = (value: RequestedActionMemo | null) =>
    onUiSessionChange({ requestedAction: value });
  const handleConfigurationDraftChange = useCallback(
    (configurationDraft: ConfigurationDraftMemo | null) => {
      onUiSessionChange({ configurationDraft });
    },
    [onUiSessionChange],
  );
  const handlePolicyDraftChange = useCallback(
    (policyDraft: PolicyDraftMemo | null) => {
      onUiSessionChange({ policyDraft });
    },
    [onUiSessionChange],
  );
  const handleTrafficPolicyDraftChange = useCallback(
    (trafficPolicyDraft: TrafficPolicyDraftMemo | null) => {
      onUiSessionChange({ trafficPolicyDraft });
    },
    [onUiSessionChange],
  );
  const navigationRevision = useRef(0);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const activePage =
    pages.find((page) => page.id === pageId) ?? initialPage;
  const activeModule = moduleForPage(activePage?.id ?? "overview", availableModules);
  const scopedDetail = isNetworkDetailPage(activePage?.id ?? "");
  const selectedNetwork = scopedDetail || (activePage?.id === "mesh_network" && knownNetworkNames(snapshot).includes(selectedNetworkState))
    ? selectedNetworkState : defaultNetworkName(snapshot, selectedNetworkState);
  const detailContext = useMemo(() => scopedDetail ? networkContext(snapshot, selectedNetwork) : null, [scopedDetail, selectedNetwork, snapshot]);
  const detailNetworkId = detailContext?.id;
  const detailScopeKey = detailContext?.id ?? detailContext?.name ?? null;
  function targetNetwork(action: NodeUiAction, values: ActionValues = {}): string | null {
    const name = typeof values.network_name === "string" ? values.network_name : null;
    if (typeof values.network_id === "string" && values.network_id) return values.network_id;
    if (name) {
      const context = networkContext(snapshot, name);
      return context.id ?? name;
    }
    return NETWORK_LIFECYCLE.has(action.id) || action.fields.some(({ id }) => id === "network_id" || id === "network_name")
      ? detailScopeKey
      : null;
  }
  const isActionPending = (action: NodeUiAction, values?: ActionValues): boolean =>
    pendingSubmissions.has(operationResourceKey(action, targetNetwork(action, values)));
  const pendingActionFor = (actionIds: ReadonlySet<string>): string | null =>
    activePage?.actions.find((action) => actionIds.has(action.id) && isActionPending(action))?.id ?? null;
  const visibleOperations = activeOperations.filter(({ scope }) => detailContext
    ? scope.network === detailScopeKey
    : scope.pageId === pageId);
  const setNetworkPolicyDraft = useCallback((value: PolicyDraftMemo) => {
    if (detailNetworkId) onUiSessionChange({ networkPolicyDraft: { id: detailNetworkId, value } });
  }, [detailNetworkId, onUiSessionChange]);
  const networkTabs = detailContext ? networkDetailPages(pages, detailContext) : undefined;
  const detailVisible = Boolean(networkTabs?.some((tab) => tab.id === activePage?.id));
  const actionSnapshot = useMemo(() => detailContext && detailVisible
    ? scopedNetworkSnapshot(snapshot, detailContext) : snapshot, [detailContext, detailVisible, snapshot]);
  const activeActions = activePage?.actions.filter((action) => detailContext
    ? detailVisible && networkActionVisible(action, detailContext)
    : networkManagerActionVisible(action.id, snapshot.memberships?.find((item) => item.network_name === selectedNetwork)?.role)) ?? [];
  const manifestActions = useMemo(
    () => [
      ...new Map(
        manifest.pages
          .flatMap((page) => page.actions)
          .map((action) => [action.id, action]),
      ).values(),
    ],
    [manifest],
  );
  const searchResults = useMemo(
    () => searchNodeSnapshot({ ...manifest, pages }, snapshot, searchQuery, locale),
    [locale, manifest, pages, searchQuery, snapshot],
  );
  const searchOpen = searchQuery.trim().length > 0;
  // Background reads should not change the page layout or move an open form.
  const controlRefreshing = manualRefreshPending;
  const maintenance = isControlMaintenance(nodeReadFailure);
  const pageErrorMessage = nodeReadFailure ? nodeReadError(locale, nodeReadFailure) : null;
  const pageSignals = pageStateSignals(snapshot, activePage?.id ?? "overview", {
    browserOnline,
    refreshing: controlRefreshing,
    stale,
    lastAuthoritativeAt,
    error: maintenance ? null : pageErrorMessage,
    maintenance,
    permissionDenied: !snapshot.permissions?.permissions.includes("view_state"),
    unsupported: pageUnsupported(snapshot, activePage?.id ?? ""),
  });
  const overviewConnected = browserOnline && !stale && !maintenance && !pageSignals.permissionDenied;
  const overviewUnavailable = !overviewConnected || !!nodeReadFailure;
  const measuringOverview =
    activePage?.id === "overview" && overviewConnected &&
    snapshot.networks.some((network) => isMeasuringNetwork(network.status));
  useEffect(() => {
    if (!measuringOverview || !liveEvents) return;
    // Runtime events already deliver new counters when traffic changes. A
    // quiet network may emit no events; revalidate only during those gaps so
    // the rate settles at zero instead of retaining a previous burst.
    const timer = window.setInterval(() => {
      if (document.visibilityState !== "visible") return;
      const query = queryClient.getQueryState(SNAPSHOT_QUERY_KEY);
      const settledAt = Math.max(query?.dataUpdatedAt ?? 0, query?.errorUpdatedAt ?? 0);
      if (Date.now() - settledAt >= OVERVIEW_IDLE_REFRESH_MS) {
        void queryClient.refetchQueries(
          { queryKey: SNAPSHOT_QUERY_KEY, type: "active" },
          { cancelRefetch: false },
        );
      }
    }, 1_000);
    return () => window.clearInterval(timer);
  }, [liveEvents, measuringOverview, queryClient]);
  const pageState = primaryPageState(pageSignals);
  const interactionBlocked = interactionBlockReason({ ...pageSignals, error: null, stale: false });
  const syncLabel = stale || nodeReadFailure
    ? "state.stale.title"
    : controlRefreshing
      ? "state.refreshing.title"
      : liveEvents
        ? "common.live"
        : "state.events.polling";

  useEffect(() => {
    const closeDrawerOutsideCompact = () => {
      if (currentNavigationLayout() !== "compact") {
        setNavigationDrawerOpen(false);
      }
    };
    window.addEventListener("resize", closeDrawerOutsideCompact);
    window.visualViewport?.addEventListener(
      "resize",
      closeDrawerOutsideCompact,
    );
    return () => {
      window.removeEventListener("resize", closeDrawerOutsideCompact);
      window.visualViewport?.removeEventListener(
        "resize",
        closeDrawerOutsideCompact,
      );
    };
  }, []);

  useEffect(() => {
    const focusSearch = (event: KeyboardEvent): void => {
      if (
        !(event.ctrlKey || event.metaKey) ||
        event.key.toLowerCase() !== "k"
      ) {
        return;
      }
      event.preventDefault();
      searchInputRef.current?.focus();
    };
    window.addEventListener("keydown", focusSearch);
    return () => window.removeEventListener("keydown", focusSearch);
  }, []);

  const languageMutation = useMutation({
    mutationFn: saveLanguagePreference,
    onSuccess: (preference) => {
      queryClient.setQueryData(LANGUAGE_QUERY_KEY, preference);
    },
  });
  const logoutMutation = useMutation({
    mutationFn: logoutOwnerSession,
    onSuccess: () =>
      queryClient.invalidateQueries({ queryKey: SESSION_QUERY_KEY }),
  });

  async function refreshDesktopOwnerSession(): Promise<void> {
    const session = await loadOwnerSession();
    if (!session.authenticated || !session.desktop_os_owner) {
      throw new AuthenticationError("desktop owner session is unavailable");
    }
    queryClient.setQueryData(SESSION_QUERY_KEY, session);
  }

  async function refresh(): Promise<void> {
    if (manualRefreshPending) return;
    setManualRefreshPending(true);
    try {
      await Promise.all([
        queryClient.refetchQueries({ queryKey: SNAPSHOT_QUERY_KEY, type: "active" }, { cancelRefetch: false }),
        queryClient.refetchQueries({ queryKey: MANIFEST_QUERY_KEY, type: "active" }, { cancelRefetch: false }),
      ]);
    } finally {
      setManualRefreshPending(false);
    }
  }

  useEffect(() => {
    const waits = operationWaits.current;
    const attempts = reauthenticationAttempts.current;
    const submissions = unconfirmedSubmissions.current;
    return () => {
      for (const { controller } of waits.values()) controller.abort();
      waits.clear();
      for (const attempt of attempts.splice(0)) attempt.reject(new AuthenticationError());
      submissions.clear();
    };
  }, []);

  async function resolveOperationOutcome(
    submitted: NodeOperationSnapshot,
    onOperation: (operation: NodeOperationSnapshot) => void,
  ): Promise<ActionSubmission> {
    onOperation(submitted);
    let operation = submitted;
    if (!operationStateIsTerminal(submitted.state)) {
      const wait: { controller: AbortController; cancelled?: NodeOperationSnapshot } = { controller: new AbortController() };
      operationWaits.current.set(submitted.operation_id, wait);
      try {
        operation = await waitForOperation(submitted.operation_id, {
          intervalMs: 1000,
          onOperation,
          signal: wait.controller.signal,
        });
      } catch (error) {
        if (!wait.cancelled) throw error;
        operation = wait.cancelled;
      } finally {
        operationWaits.current.delete(submitted.operation_id);
      }
    }
    onOperation(operation);
    if (operation.result) {
      return {
        outcome: validateCommandOutcome(operation.result.outcome),
        operation,
      };
    }
    if (operation.state === "succeeded") {
      throw new Error(label(locale, "common.operation_failed_generic"));
    }
    return { operation };
  }

  async function withReauthentication<T>(
    operation: () => Promise<T>,
  ): Promise<T> {
    try {
      return await operation();
    } catch (error) {
      if (!(error instanceof ReauthenticationRequiredError)) throw error;
      if (queryClient.getQueryData<OwnerSession>(SESSION_QUERY_KEY)?.desktop_os_owner) {
        await refreshDesktopOwnerSession();
        return operation();
      }
      if (queryClient.getQueryData<OwnerSession>(SESSION_QUERY_KEY)?.passwordless_login) {
        const session = await reauthenticateWithPassword();
        queryClient.setQueryData(SESSION_QUERY_KEY, session);
        return operation();
      }
      return new Promise<T>((resolve, reject) => {
        reauthenticationAttempts.current.push({
          retry: operation,
          resolve: (value) => resolve(value as T),
          reject,
        });
        setReauthenticationFailure("");
        setReauthenticationOpen(true);
      });
    }
  }

  function sendWithReauthentication(
    envelope: NodeCommandHttpRequest,
  ): Promise<NodeApiCommandResponse> {
    return withReauthentication(() => sendCommand(envelope));
  }

  async function exportRelayAudit(
    request: RelayAuditExportRequest,
  ): Promise<RelayAuditExportReceipt> {
    const exported = await withReauthentication(() =>
      requestOwnerAuditExport({
        ...request,
        resource_prefix: "node_command:",
      }),
    );
    downloadOwnerAuditExport(exported);
    return {
      filename: exported.filename,
      record_count: exported.bundle.records.length,
    };
  }

  function finishReauthentication(error?: AuthenticationError): ReauthenticationAttempt[] {
    const attempts = reauthenticationAttempts.current.splice(0);
    setReauthenticationOpen(false);
    setReauthenticationFailure("");
    setReauthenticationPassword("");
    if (error) attempts.forEach((attempt) => attempt.reject(error));
    return attempts;
  }

  function cancelReauthentication(): void {
    if (reauthenticationPending) return;
    const error = new Error(label(locale, "owner_auth.reauth.cancelled"));
    finishReauthentication().forEach((attempt) => attempt.reject(error));
  }

  async function reauthenticateAndRetry(): Promise<void> {
    if (!reauthenticationAttempts.current.length || reauthenticationPending) return;
    setReauthenticationPending(true);
    setReauthenticationFailure("");
    try {
      const session = await reauthenticateWithPassword(passwordConfigured ? reauthenticationPassword : undefined);
      queryClient.setQueryData(SESSION_QUERY_KEY, session);
      for (const attempt of finishReauthentication()) {
        void attempt.retry().then(attempt.resolve, attempt.reject);
      }
    } catch (error) {
      if (error instanceof AuthenticationError) {
        finishReauthentication(error);
        void queryClient.invalidateQueries({ queryKey: SESSION_QUERY_KEY });
      } else {
        setReauthenticationFailure(label(locale, ownerPasswordErrorKey(error)));
      }
    } finally {
      setReauthenticationPassword("");
      setReauthenticationPending(false);
    }
  }

  async function submitAction(
    action: NodeUiAction,
    values: ActionValues,
    onOperation: (operation: NodeOperationSnapshot) => void,
    retryScope?: OperationScope,
  ): Promise<ActionSubmission> {
    const submissionView = navigationRevision.current;
    if (!retryScope && detailContext) {
      if (!detailVisible || !networkActionVisible(action, detailContext)) {
        throw new Error(label(locale, "network.no_longer_available"));
      }
      values = { ...values, ...networkActionTarget(action, detailContext) };
    }
    const scope = retryScope ?? {
      pageId,
      network: targetNetwork(action, values),
      lifecycleNetwork: detailContext && NETWORK_LIFECYCLE.has(action.id) ? detailContext.name : null,
    };
    const resourceKey = operationResourceKey(action, scope.network);
    if (inFlightResources.current.has(resourceKey)) {
      throw new Error(label(locale, "common.control_pending"));
    }
    inFlightResources.current.add(resourceKey);
    setPendingSubmissions(new Set(inFlightResources.current));
    const fingerprint = JSON.stringify([
      action.id,
      scope.network,
      Object.keys(values)
        .sort()
        .map((key) => [key, values[key]]),
    ]);
    const previousOperation = activeOperations.find((entry) => entry.resourceKey === resourceKey && entry.followUpNeeded);
    const unconfirmed = unconfirmedSubmissions.current.get(resourceKey);
    const idempotencyKey = unconfirmed?.fingerprint === fingerprint ? unconfirmed.key : newIdempotencyKey();
    let operationId: string | undefined;
    const rememberOperation = (operation: NodeOperationSnapshot) => {
      operationId = operation.operation_id;
      setActiveOperations((current) => [
        ...current.filter((entry) => entry.resourceKey !== resourceKey &&
          entry.operation.operation_id !== operation.operation_id),
        {
          scope,
          resourceKey,
          action,
          values: { ...values },
          fingerprint,
          operation,
          followUpNeeded: false,
        },
      ]);
      onOperation(operation);
    };
    try {
      let submission: ActionSubmission;
      let directResult: NodeApiCommandResponse["result"];
      if (previousOperation) {
        if (previousOperation.fingerprint !== fingerprint) throw new Error(label(locale, "operation.check_again"));
        submission = await resolveOperationOutcome(previousOperation.operation, rememberOperation);
      } else {
        const envelope = commandEnvelope(nextRequestId(), action, values, locale, idempotencyKey);
        if (scope.lifecycleNetwork) {
          envelope.request.command = pinNetworkLifecycleCommand(envelope.request.command, scope.lifecycleNetwork);
        }
        let response: NodeApiCommandResponse;
        try {
          response = await sendWithReauthentication(envelope);
        } catch (error) {
          if (error instanceof TypeError || error instanceof NodeReadTimeoutError || error instanceof ContractError ||
            (error instanceof HttpError && error.status >= 500)) {
            unconfirmedSubmissions.current.set(resourceKey, { fingerprint, key: idempotencyKey });
          }
          throw error;
        }
        unconfirmedSubmissions.current.delete(resourceKey);
        directResult = response.result;
        if (response.result) {
          submission = {
            outcome: validateCommandOutcome(response.result.outcome),
            operation: response.operation ?? undefined,
          };
        } else if (response.operation) {
          submission = await resolveOperationOutcome(response.operation, rememberOperation);
        } else {
          throw new Error(label(locale, "common.operation_failed_generic"));
        }
      }
      if (submission.operation) {
        rememberOperation(submission.operation);
      }
      const receipt = directResult ?? submission.operation?.result;
      if (receipt?.warning === "activity_not_saved") setActivityNotSaved(true);
      if (submission.outcome?.status === "diagnostics") {
        setRecentDiagnostics(submission.outcome.data);
      } else if (submission.outcome?.status === "identity_rotated") {
        const rotation = submission.outcome.data;
        const current =
          queryClient.getQueryData<NodeSnapshot>(SNAPSHOT_QUERY_KEY) ??
          snapshot;
        if (current.identity) {
          queryClient.setQueryData<NodeSnapshot>(SNAPSHOT_QUERY_KEY, {
            ...current,
            identity: {
              ...current.identity,
              node_id: rotation.new_node_id,
              public_key_fingerprint: rotation.new_fingerprint,
              created_at_unix_ms: rotation.created_at_unix_ms,
            },
          });
        }
      } else if (submission.outcome?.status === "snapshot") {
        queryClient.setQueryData(SNAPSHOT_QUERY_KEY, submission.outcome.data);
      } else if (
        submission.outcome?.status === "network_joined" ||
        submission.outcome?.status === "network_left"
      ) {
        queryClient.setQueryData(
          SNAPSHOT_QUERY_KEY,
          submission.outcome.data.snapshot,
        );
      } else if (submission.outcome && submission.outcome.status !== "rejected" &&
        !actionIsReadOnly(action.id)) {
        void queryClient.invalidateQueries({ queryKey: SNAPSHOT_QUERY_KEY }, { cancelRefetch: false });
      }
      if (navigationRevision.current === submissionView && submission.outcome?.status === "network_left" &&
          submission.outcome.data.left && submission.outcome.data.network_name === selectedNetwork) {
        setSelectedNetworkState("");
        navigate("networks");
      } else if (navigationRevision.current === submissionView &&
          (submission.outcome?.status === "network_created" || submission.outcome?.status === "network_joined")) {
        setSelectedNetworkState(submission.outcome.status === "network_created"
          ? submission.outcome.data.network_name : submission.outcome.data.membership.network_name);
        setRequestedAction(null);
        setPageId(NETWORK_DETAIL);
      }
      return submission;
    } catch (error) {
      if (operationId) {
        setActiveOperations((current) => current.map((entry) =>
          entry.operation.operation_id === operationId && !operationStateIsTerminal(entry.operation.state)
            ? { ...entry, followUpNeeded: true } : entry,
        ));
      }
      throw error;
    } finally {
      inFlightResources.current.delete(resourceKey);
      setPendingSubmissions(new Set(inFlightResources.current));
    }
  }

  async function cancelActiveOperation(operationId: string): Promise<void> {
    const operation = await cancelOperation(operationId);
    const terminal = operationStateIsTerminal(operation.state);
    const wait = operationWaits.current.get(operationId);
    if (terminal && wait) {
      wait.cancelled = operation;
      wait.controller.abort();
    }
    setActiveOperations((current) => current.map((entry) =>
      entry.operation.operation_id === operationId && !operationStateIsTerminal(entry.operation.state)
        ? { ...entry, operation, followUpNeeded: !terminal && entry.followUpNeeded } : entry,
    ));
  }

  async function retryActiveOperation(operationId: string): Promise<void> {
    const tracked = activeOperations.find(
      (entry) => entry.operation.operation_id === operationId,
    );
    if (!tracked) throw new Error(label(locale, "common.operation_failed_generic"));
    await submitAction(tracked.action, tracked.values, () => {}, tracked.scope);
  }

  async function submitConfigurationAction(
    action: NodeUiAction,
    values: ActionValues,
  ): Promise<NodeCommandOutcome> {
    const submission = await submitAction(action, values, () => {});
    if (submission.outcome) return submission.outcome;
    throw new Error(label(locale, "common.operation_failed_generic"));
  }

  function navigate(nextPage: string, networkName?: string): void {
    if (!pages.some((page) => page.id === nextPage)) return;
    if (isNetworkDetailPage(nextPage)) {
      const name = networkName || selectedNetwork || knownNetworkNames(snapshot)[0];
      if (!name) return;
      if (networkName && !knownNetworkNames(snapshot).includes(name)) return;
      setSelectedNetworkState(name);
    } else if (networkName && knownNetworkNames(snapshot).includes(networkName)) {
      setSelectedNetworkState(networkName);
    }
    setRequestedAction(null);
    if (nextPage !== pageId || (networkName && networkName !== selectedNetwork)) {
      ++navigationRevision.current;
      const workspace = document.getElementById("page-content");
      if (workspace) workspace.scrollTop = 0;
    }
    setPageId(nextPage);
    setSearchQuery("");
    document.getElementById("page-content")?.focus();
  }

  function navigateToSearchResult(result: SearchResult): void {
    navigate(result.pageId, result.networkName);
  }

  function clearSearch(focusInput = false): void {
    setSearchQuery("");
    if (focusInput) searchInputRef.current?.focus();
  }

  function requestAction(actionId: string, initialValues?: ActionValues): void {
    const destination = activePage?.actions.some((action) => action.id === actionId)
      ? activePage : pages.find((page) => page.actions.some((action) => action.id === actionId));
    if (!destination) return;
    if (isNetworkDetailPage(destination.id)) {
      const requestedId = initialValues?.network_id;
      const known = knownNetworkNames(snapshot);
      const requestedName = typeof initialValues?.network_name === "string" ? initialValues.network_name
        : typeof requestedId === "string" ? known.find((name) => networkContext(snapshot, name).id === requestedId) : selectedNetwork;
      if (!requestedName || !known.includes(requestedName)) return;
      const context = networkContext(snapshot, requestedName);
      const action = destination.actions.find((entry) => entry.id === actionId);
      if (!action || !networkActionVisible(action, context) || !networkDetailPages(pages, context).includes(destination)) return;
      if (destination.id !== activePage?.id || requestedName !== selectedNetwork) navigate(destination.id, requestedName);
      initialValues = { ...initialValues, ...networkActionTarget(action, context) };
    } else if (destination.id !== activePage?.id) {
      navigate(destination.id);
    }
    requestedActionSequence.current += 1;
    setRequestedAction({ requestId: requestedActionSequence.current, actionId, values: initialValues });
  }

  function selectModule(module: ModuleDefinition): void {
    const availablePageIds = new Set(pages.map((page) => page.id));
    const next = availablePageIds.has(module.defaultPageId)
      ? module.defaultPageId
      : [...module.pages, ...module.secondaryPageIds].find((id) => availablePageIds.has(id));
    if (next) navigate(next);
    setNavigationDrawerOpen(false);
  }

  const subpages = activeModule.pages
    .map((id) => pages.find((page) => page.id === id))
    .filter((page): page is NodeUiPage => Boolean(page));
  const navigationFooter = (
    <>
      <span
        className={
          syncLabel === "common.live" ? "stale-indicator" : "stale-indicator active"
        }
      >
        <span aria-hidden="true" />{" "}
        {label(locale, syncLabel)}
      </span>
    </>
  );

  return (
    <div
      className="app-shell"
      data-navigation-mode={navigationLayout}
    >
      <a className="skip-link" href="#page-content">
        {label(locale, "common.skip_content")}
      </a>
      {navigationLayout === "mobile" ? (
        <BottomNavigation
          locale={locale}
          activeModuleId={activeModule.id}
          modules={availableModules}
          onSelect={selectModule}
        />
      ) : null}
      {navigationLayout === "desktop" ? (
        <NavigationPanel
          locale={locale}
          activeModuleId={activeModule.id}
          activePageId={activePage?.id}
          pages={pages}
          onSelectPage={navigate}
          modules={availableModules}
          footer={navigationFooter}
          onSelect={selectModule}
        />
      ) : null}
      <NavigationDrawer
        open={navigationLayout === "compact" && navigationDrawerOpen}
        locale={locale}
        activeModuleId={activeModule.id}
        activePageId={activePage?.id}
        pages={pages}
        onSelectPage={navigate}
        modules={availableModules}
        footer={navigationFooter}
        onSelect={selectModule}
        onClose={closeNavigationDrawer}
      />

      <div className="app-main" data-page={activePage?.id}>
        <header className="global-bar" data-ui-region="topbar">
          {navigationLayout === "compact" ? (
            <button
              ref={navigationTriggerRef}
              className="icon-button navigation-drawer-trigger"
              type="button"
              aria-label={label(locale, "common.open_navigation")}
              aria-expanded={navigationDrawerOpen}
              onClick={() =>
                navigationDrawerOpen
                  ? closeNavigationDrawer()
                  : setNavigationDrawerOpen(true)
              }
            >
              <Menu size={18} />
            </button>
          ) : null}
          {activePage && activeModule.secondaryPageIds.includes(activePage.id) ? (
            <span className="page-context-title">{label(locale, activePage.title_key)}</span>
          ) : null}
          <div className="global-search global-search-topbar">
            <SearchIcon
              className="global-search-icon"
              size={15}
              aria-hidden="true"
            />
            <input
              ref={searchInputRef}
              id="global-search-input"
              type="text"
              value={searchQuery}
              aria-label={label(locale, "common.search")}
              aria-controls={searchOpen ? "global-search-results" : undefined}
              aria-expanded={searchOpen}
              autoComplete="off"
              spellCheck={false}
              placeholder={label(locale, "common.search_placeholder")}
              onChange={(event) => setSearchQuery(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Escape") clearSearch(true);
              }}
            />
            {searchOpen ? (
              <button
                className="global-search-clear"
                type="button"
                aria-label={label(locale, "common.search_clear")}
                onClick={() => clearSearch(true)}
              >
                <X size={14} />
              </button>
            ) : null}
          </div>
          <div className="global-context">
            <TopStatus snapshot={snapshot} locale={locale} />
          </div>
          <div className="global-actions">
            <button
              className="icon-button"
              type="button"
              disabled={manualRefreshPending}
              onClick={() => void refresh()}
              title={label(locale, "common.refresh")}
              aria-label={label(locale, "common.refresh")}
            >
              <RefreshCw
                className={
                  manualRefreshPending ? "spin" : undefined
                }
                size={17}
              />
            </button>
          </div>
        </header>

        <div className="secondary-shell">
          {activePage && !activeModule.secondaryPageIds.includes(activePage.id) &&
          (activeModule.id !== "features" || navigationLayout === "mobile") ? (
            <PageSwitcher
              locale={locale}
              pages={subpages}
              activePageId={activePage.id}
              onSelect={navigate}
            />
          ) : null}
          {searchOpen ? (
            <div className="global-search-panel" id="global-search-results">
              {searchResults.length === 0 ? (
                <div className="global-search-empty" role="status">
                  {label(locale, "common.search_no_results")}
                </div>
              ) : (
                <ul
                  className="global-search-results"
                  role="list"
                  aria-label={label(locale, "common.search_results")}
                >
                  {searchResults.map((result) => (
                    <li id={searchElementId(result)} key={result.id}>
                      <button
                        className="global-search-result"
                        type="button"
                        aria-label={`${label(locale, searchKindKey(result.kind))} · ${result.title} · ${result.detail}`}
                        onClick={() => navigateToSearchResult(result)}
                      >
                        <span className="global-search-result-copy">
                          <strong>{result.title}</strong>
                          <span>{result.detail}</span>
                        </span>
                        <span className="global-search-result-kind">
                          {label(locale, searchKindKey(result.kind))}
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          ) : null}

          {!maintenance && pageErrorMessage ? (
            <div className="app-banner danger" role="alert">
              {pageErrorMessage}
            </div>
          ) : null}
        </div>
        <main className="workspace" id="page-content" tabIndex={-1}>
          {activePage ? (
            <>
              <div className="page-content-stack" data-ui-region="content">
                {activityNotSaved ? (
                  <div className="inline-notice warning" role="status">
                    <AlertCircle size={15} aria-hidden="true" />
                    <span>{label(locale, "operation.activity_not_saved")}</span>
                    <button
                      className="icon-button"
                      type="button"
                      aria-label={label(locale, "common.close")}
                      onClick={() => setActivityNotSaved(false)}
                    >
                      <X size={15} />
                    </button>
                  </div>
                ) : null}
                <StateNotice
                  state={pageState}
                  locale={locale}
                  lastAuthoritativeAt={
                    lastAuthoritativeAt
                  }
                />
                <PageContent
                  ownerPasswordConfigured={desktopOsOwner ? undefined : ownerSession?.password_configured}
                  languageSettings={{
                    preference: languagePreference,
                    pending: languageMutation.isPending,
                    failed: languageMutation.isError,
                    onChange: (preference) => languageMutation.mutate(preference),
                  }}
                  onLogout={!desktopOsOwner && passwordConfigured ? () => logoutMutation.mutate() : undefined}
                  logoutPending={logoutMutation.isPending}
                  logoutFailed={logoutMutation.isError}
                  isActionPending={isActionPending}
                  interactionBlocked={interactionBlocked}
                  page={activePage}
                  snapshot={snapshot}
                  canViewActivity={pages.some((page) => page.id === "activity")}
                  canManageExit={pages.some((page) => page.id === "exit_node")}
                  locale={locale}
                  selectedNetwork={selectedNetwork}
                  networkTabs={networkTabs}
                  recentDiagnostics={recentDiagnostics}
                  lastSnapshotReceivedAt={lastAuthoritativeAt}
                  headingActions={
                    <ActionPanel
                      key={`${activePage.id}:${detailContext?.id ?? detailContext?.name ?? ""}`}
                      showToolbar={!(["settings", "mesh_dns"].includes(activePage.id))}
                      pageId={activePage.id}
                      actions={activeActions.filter((action) =>
                        !CONFIGURATION_ACTION_IDS.has(action.id) && !POLICY_ACTION_IDS.has(action.id) &&
                        !TRAFFIC_POLICY_ACTION_IDS.has(action.id) && action.id !== "update_routing" &&
                        !(activePage.id === "mesh_dns" && ["get_network_allocation", "update_network_allocation"].includes(action.id)),
                      )}
                      actionGroups={manifest.action_groups}
                      snapshot={actionSnapshot}
                      networkTarget={detailContext && detailVisible ? detailContext : null}
                      selectedNetwork={selectedNetwork}
                      locale={locale}
                      isActionPending={isActionPending}
                      interactionBlocked={interactionBlocked}
                      requestedAction={requestedAction}
                      operation={null}
                      onRequestedActionOpened={() => setRequestedAction(null)}
                      onCancel={cancelActiveOperation}
                      onRetryOperation={retryActiveOperation}
                      onSubmit={submitAction}
                    />
                  }
                  pageStatus={
                    visibleOperations.length ? (
                      <div className="page-operation-status">
                        {visibleOperations                          .map((entry) => (
                            <OperationStatusCard
                              key={entry.operation.operation_id}
                              operation={entry.operation}
                              locale={locale}
                              followUpNeeded={entry.followUpNeeded}
                              onCancel={cancelActiveOperation}
                              onRetry={() => retryActiveOperation(entry.operation.operation_id)}
                            />
                          ))}
                      </div>
                    ) : null
                  }
                  manifestActions={manifestActions}
                  onSubmitAction={submitAction}
                  onExportRelayAudit={exportRelayAudit}
                  overviewSampledAt={measuringOverview && !overviewUnavailable ? lastAuthoritativeAt : null}
                  overviewUnavailable={overviewUnavailable}
                  topologySignals={{
                    refreshing: controlRefreshing,
                    stale,
                    offline: !browserOnline,
                    error: maintenance ? null : pageErrorMessage,
                    permissionDenied:
                      !snapshot.permissions?.permissions.includes("view_state"),
                  }}
                  activitySignals={{
                    refreshing: controlRefreshing,
                    stale,
                    offline: !browserOnline,
                    error: maintenance ? null : pageErrorMessage,
                    permissionDenied:
                      !snapshot.permissions?.permissions.includes("view_state"),
                  }}
                  footer={
                    <>
                      {activePage.actions.some((action) =>
                        CONFIGURATION_ACTION_IDS.has(action.id),
                      ) ? (
                        <ConfigurationWorkflow
                          connectionForm
                          meshDnsForm={activePage.id === "mesh_dns"}
                          actions={activePage.actions.filter((action) =>
                            CONFIGURATION_ACTION_IDS.has(action.id),
                          )}
                          snapshot={snapshot}
                          selectedNetwork={selectedNetwork}
                          locale={locale}
                          pendingAction={pendingActionFor(CONFIGURATION_ACTION_IDS)}
                          interactionBlocked={interactionBlocked}
                          draft={uiSession.configurationDraft}
                          onDraftChange={handleConfigurationDraftChange}
                          onSubmit={submitConfigurationAction}
                        />
                      ) : null}
                      {activePage.id === "network_security" && detailContext && detailVisible ? (
                        activeActions.some((action) => POLICY_ACTION_IDS.has(action.id)) && detailContext.id ? (
                          <PolicyWorkflow
                            key={detailContext.id}
                            actions={activeActions}
                            snapshot={actionSnapshot}
                            selectedNetwork={selectedNetwork}
                            networkScopeId={detailContext.id}
                            locale={locale}
                            pendingAction={pendingActionFor(POLICY_ACTION_IDS)}
                            interactionBlocked={interactionBlocked}
                            draft={uiSession.networkPolicyDraft?.id === detailContext.id ? uiSession.networkPolicyDraft.value : null}
                            onDraftChange={setNetworkPolicyDraft}
                            onSubmit={submitConfigurationAction}
                          />
                        ) : <div className="empty-state">{label(locale, "network.security.read_only")}</div>
                      ) : null}
                      {activePage.id === "settings" && activePage.actions.some((action) => POLICY_ACTION_IDS.has(action.id)) ? (
                        <details className="surface-card advanced-disclosure" open={localPolicyExpanded}
                          onToggle={(event) => setLocalPolicyExpanded(event.currentTarget.open)}>
                          <summary>{label(locale, "settings.policy_bundle")}</summary>
                          {localPolicyExpanded ? <PolicyWorkflow
                            actions={activePage.actions.filter((action) => POLICY_ACTION_IDS.has(action.id))}
                            snapshot={snapshot} selectedNetwork={selectedNetwork} locale={locale}
                            pendingAction={pendingActionFor(POLICY_ACTION_IDS)} interactionBlocked={interactionBlocked}
                            draft={uiSession.policyDraft} onDraftChange={handlePolicyDraftChange} onSubmit={submitConfigurationAction}
                          /> : null}
                        </details>
                      ) : null}
                      {activePage.actions.some((action) =>
                        TRAFFIC_POLICY_ACTION_IDS.has(action.id),
                      ) ? (
                        <details className="surface-card advanced-disclosure">
                          <summary>{label(locale, "routing.workspace.rules")}</summary>
                        <TrafficRoutingWorkflow
                          actions={activePage.actions.filter((action) =>
                            TRAFFIC_POLICY_ACTION_IDS.has(action.id),
                          )}
                          snapshot={snapshot}
                          selectedNetwork={selectedNetwork}
                          locale={locale}
                          pendingAction={pendingActionFor(TRAFFIC_POLICY_ACTION_IDS)}
                          interactionBlocked={interactionBlocked}
                          draft={uiSession.trafficPolicyDraft}
                          onDraftChange={handleTrafficPolicyDraftChange}
                          onSubmit={submitConfigurationAction}
                          onNavigate={navigate}
                        />
                        </details>
                      ) : null}
                    </>
                  }
                  onSelectNetwork={setSelectedNetworkState}
                  onNavigate={navigate}
                  onRequestAction={requestAction}
                />
              </div>
            </>
          ) : (
            <div className="empty-state">
              {label(locale, "common.manifest_not_loaded")}
            </div>
          )}
        </main>
        <Dialog.Root
          open={reauthenticationOpen}
          onOpenChange={(open) => {
            if (!open) cancelReauthentication();
          }}
        >
          <Dialog.Portal>
            <Dialog.Overlay className="dialog-overlay owner-reauth-overlay" />
            <Dialog.Content className="dialog-content confirm-dialog owner-reauth-dialog">
              <div className="dialog-heading">
                <div className="dialog-icon">
                  <KeyRound size={20} />
                </div>
                <div>
                  <Dialog.Title>
                    {label(locale, "owner_auth.reauth.title")}
                  </Dialog.Title>
                  <Dialog.Description>
                    {label(locale, "owner_auth.reauth.description")}
                  </Dialog.Description>
                </div>
              </div>
              {reauthenticationFailure ? (
                <p className="form-error" role="alert">
                  {reauthenticationFailure}
                </p>
              ) : null}
              <form onSubmit={(event) => { event.preventDefault(); void reauthenticateAndRetry(); }}>
              {passwordConfigured && (
                <label className="form-field">
                  <span>{label(locale, "owner_auth.password.label")}</span>
                  <input type="password" autoComplete="current-password" required
                    value={reauthenticationPassword} onChange={(event) => setReauthenticationPassword(event.target.value)} />
                </label>
              )}
              <div className="dialog-actions">
                <button
                  className="secondary-button"
                  type="button"
                  disabled={reauthenticationPending}
                  onClick={cancelReauthentication}
                >
                  {label(locale, "common.cancel")}
                </button>
                <button
                  className="primary-button"
                  type="submit"
                  disabled={reauthenticationPending}
                >
                  {label(locale, "owner_auth.password.confirm")}
                </button>
              </div>
              </form>
              <Dialog.Close asChild>
                <button
                  className="icon-button dialog-close"
                  type="button"
                  disabled={reauthenticationPending}
                  aria-label={label(locale, "common.close")}
                >
                  <X size={17} />
                </button>
              </Dialog.Close>
            </Dialog.Content>
          </Dialog.Portal>
        </Dialog.Root>
      </div>
    </div>
  );
}

export function App(): JSX.Element {
  const queryClient = useQueryClient();
  const sessionQuery = useQuery({
    queryKey: SESSION_QUERY_KEY,
    queryFn: loadOwnerSession,
    retry: false,
    staleTime: 30_000,
    refetchInterval: (query) =>
      query.state.data?.desktop_os_owner ? 4 * 60 * 1000 : false,
  });
  const authenticated = sessionQuery.data?.authenticated === true;
  const eventState = useNodeEvents(authenticated, queryClient);
  const needsRefresh = (dataUpdatedAt: number) =>
    eventState.interruptedAt !== null && dataUpdatedAt <= eventState.interruptedAt;
  const fallbackRefreshInterval = ({ state }: { state: { dataUpdatedAt: number; error: unknown } }) => {
    if (state.error instanceof AuthenticationError) return false;
    return !eventState.live || needsRefresh(state.dataUpdatedAt) || state.error
      ? EVENT_FALLBACK_REFRESH_MS
      : false;
  };
  const languageQuery = useQuery({
    queryKey: LANGUAGE_QUERY_KEY,
    queryFn: loadLanguagePreference,
    enabled: authenticated,
    retry: false,
  });
  const manifestQuery = useQuery({
    queryKey: MANIFEST_QUERY_KEY,
    queryFn: loadManifest,
    enabled: authenticated,
    refetchInterval: ({ state }) => state.error && !(state.error instanceof AuthenticationError)
      ? EVENT_FALLBACK_REFRESH_MS : false,
    retry: (attempt, error) =>
      queryClient.getQueryData(MANIFEST_QUERY_KEY) === undefined && retryInitialNodeRead(attempt, error),
    retryDelay: INITIAL_READ_RETRY_DELAY_MS,
  });
  const snapshotQuery = useQuery({
    queryKey: SNAPSHOT_QUERY_KEY,
    queryFn: ({ signal }) =>
      loadSnapshot(queryClient.getQueryData<NodeSnapshot>(SNAPSHOT_QUERY_KEY), signal),
    enabled: authenticated,
    refetchInterval: fallbackRefreshInterval,
    retry: (attempt, error) =>
      queryClient.getQueryData(SNAPSHOT_QUERY_KEY) === undefined && retryInitialNodeRead(attempt, error),
    retryDelay: INITIAL_READ_RETRY_DELAY_MS,
    placeholderData: (previous) => previous,
  });
  const lastActionContext = useRef<string | null>(null);
  const actionContext = snapshotQuery.data && JSON.stringify([
    snapshotQuery.data.permissions?.access_model,
    [...(snapshotQuery.data.permissions?.permissions ?? [])].sort(),
    (snapshotQuery.data.capabilities?.capabilities ?? []).map(({ kind, state }) => `${kind}:${state}`).sort(),
  ]);
  useEffect(() => {
    if (!authenticated || actionContext === undefined) {
      lastActionContext.current = null;
      return;
    }
    const previous = lastActionContext.current;
    lastActionContext.current = actionContext;
    if (previous !== null && previous !== actionContext) {
      void queryClient.invalidateQueries({ queryKey: MANIFEST_QUERY_KEY }, { cancelRefetch: false });
    }
  }, [authenticated, actionContext, queryClient]);
  const browserOnline = useBrowserOnline();
  const desktopOsOwner = sessionQuery.data?.desktop_os_owner === true;
  const canRenewSession = desktopOsOwner || (authenticated && sessionQuery.data?.passwordless_login === true);
  const refetchOwnerSession = sessionQuery.refetch;
  const hasRenewableAuthenticationError = canRenewSession && (
    sessionQuery.error instanceof AuthenticationError ||
    sessionQuery.data?.authenticated === false ||
    manifestQuery.error instanceof AuthenticationError ||
    snapshotQuery.error instanceof AuthenticationError
  );
  const [sessionRecoveryError, setSessionRecoveryError] = useState<unknown>(null);
  const sessionRecoveryInFlight = useRef(false);
  const recoverOwnerSession = useCallback(async () => {
    const result = await refetchOwnerSession();
    if (result.error) throw result.error;
    if (desktopOsOwner && (!result.data?.authenticated || !result.data.desktop_os_owner)) {
      throw new AuthenticationError("desktop owner session is unavailable");
    }
    // A password may have been set on another client since the last read.
    if (!result.data?.authenticated) return;
    await Promise.all([
      queryClient.refetchQueries({ queryKey: MANIFEST_QUERY_KEY, type: "active" }, { throwOnError: true }),
      queryClient.refetchQueries({ queryKey: SNAPSHOT_QUERY_KEY, type: "active" }, { throwOnError: true }),
    ]);
  }, [desktopOsOwner, queryClient, refetchOwnerSession]);
  const startSessionRecovery = useCallback(() => {
    if (sessionRecoveryInFlight.current) return;
    sessionRecoveryInFlight.current = true;
    setSessionRecoveryError(null);
    void recoverOwnerSession()
      .catch(setSessionRecoveryError)
      .finally(() => {
        sessionRecoveryInFlight.current = false;
      });
  }, [recoverOwnerSession]);
  useEffect(() => {
    if (hasRenewableAuthenticationError) startSessionRecovery();
  }, [hasRenewableAuthenticationError, startSessionRecovery]);
  const [uiSession, setUiSession] = useState<UiSessionMemo>(EMPTY_UI_SESSION);
  const updateUiSession = useCallback((patch: Partial<UiSessionMemo>) => {
    setUiSession((current) => ({ ...current, ...patch }));
  }, []);
  const locale = useMemo(
    () => resolveLocale(languageQuery.data),
    [languageQuery.data],
  );
  useEffect(() => {
    window.FuckIPV6I18n?.applyDocument(document, locale);
  }, [locale]);
  if (sessionQuery.isPending) return <LoadingScreen locale={locale} />;
  if (hasRenewableAuthenticationError) {
    if (sessionRecoveryError) {
      return (
        <FatalScreen
          locale={locale}
          title={label(locale, "owner_auth.session.auth_failed")}
          detail={errorMessage(locale)}
          onRetry={startSessionRecovery}
        />
      );
    }
    return <LoadingScreen locale={locale} />;
  }
  if (
    sessionQuery.error instanceof AuthenticationError ||
    sessionQuery.data?.authenticated === false
  ) {
    return <LoginScreen locale={locale} />;
  }
  if (sessionQuery.error) {
    return (
      <FatalScreen
        locale={locale}
        title={label(locale, "owner_auth.session.auth_failed")}
        detail={nodeReadError(locale, sessionQuery.error)}
        onRetry={() => void sessionQuery.refetch()}
      />
    );
  }
  if (
    manifestQuery.error instanceof AuthenticationError ||
    snapshotQuery.error instanceof AuthenticationError
  ) {
    return <LoginScreen locale={locale} />;
  }
  if (
    (manifestQuery.error || snapshotQuery.error) &&
    (!manifestQuery.data || !snapshotQuery.data)
  ) {
    return (
      <FatalScreen
        locale={locale}
        title={label(locale, "state.error.title")}
        detail={nodeReadError(locale, manifestQuery.error ?? snapshotQuery.error)}
        onRetry={() => {
          void manifestQuery.refetch();
          void snapshotQuery.refetch();
        }}
      />
    );
  }
  if (!manifestQuery.data || !snapshotQuery.data) {
    return <AuthenticatedLoadingShell locale={locale} />;
  }
  const stale = needsRefresh(snapshotQuery.dataUpdatedAt);
  return (
    <AppShell
      manifest={manifestQuery.data}
      snapshot={snapshotQuery.data}
      locale={locale}
      languagePreference={languageQuery.data ?? "system"}
      liveEvents={eventState.live}
      stale={stale}
      browserOnline={browserOnline}
      lastAuthoritativeAt={
        snapshotQuery.dataUpdatedAt > 0 ? snapshotQuery.dataUpdatedAt : null
      }
      nodeReadFailure={snapshotQuery.error ?? manifestQuery.error}
      uiSession={uiSession}
      onUiSessionChange={updateUiSession}
      queryClient={queryClient}
    />
  );
}
