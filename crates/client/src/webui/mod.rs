mod automatic_tls;
pub mod controller;
mod file_api;
#[cfg(any(target_os = "linux", target_os = "windows"))]
mod message;
mod node_surface;
mod public_claim;
pub mod security;
mod tls;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix_desktop;
#[cfg(windows)]
mod windows_desktop;

use crate::config_manager::ConfigManager;
use crate::node::{
    NodeCommandContext, NodeHttpAdapter, NodeProblem, NodeProblemCode, NodeStateStore,
};
use crate::owner_security::service::{
    AuthenticatedOwnerSession, IssuedOwnerSession, OwnerBootstrapChannel, OwnerSecurityError,
    OwnerSecurityService, OwnerSessionScope,
};
use crate::ui::{SurfaceLease, UiModeResolution};
use anyhow::{Context, Result};
use automatic_tls::AutomaticTls;
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, Extension, Query, State,
    },
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Json, Response},
    routing::{delete, get, post},
    Router,
};
pub use controller::{
    AppController, AppControllerError, AppUiState, BanRequest, ConnectRequest, CoordinatorPeerDto,
    CoordinatorTrafficDto, FilePeerTarget, HostRequest, LogsResponse, PeerUiInfo,
    RuntimeTrafficDto, UnifiedSnapshotResponse, UpdateRoutingRequest,
};
use file_api::FileWebState;
use fuckipv6_common::domain::AuditExportFilter;
use fuckipv6_common::i18n::{LanguagePreference, Locale};
use fuckipv6_coordinator::dto::{
    BlacklistActionRequest, BlacklistActionResponse, NetworkConfigApiResponse, NetworkConfigDto,
    UpdateNetworkConfigRequest,
};
use fuckipv6_coordinator::signaling::session::PeerSnapshot;
use public_claim::PublicClaimConfig;
use security::{http_url, MutationRateLimiter, WebUiAuth, WebUiConfig, WebUiLoginError};
pub use security::{
    DEFAULT_WEBUI_BIND, DEFAULT_WEBUI_PORT, ENV_WEBUI_ALLOW_REMOTE, ENV_WEBUI_BIND,
    ENV_WEBUI_JWT_SECRET, ENV_WEBUI_PASSWORD, ENV_WEBUI_USERNAME,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tls::WebUiTlsConfig;
use webauthn_rs::prelude::Url;

pub fn create_app_web_router(controller: Arc<AppController>) -> Result<Router> {
    Ok(create_app_web_router_with_auth(
        controller,
        WebUiAuth::from_process_env()?,
    ))
}

/// Build a WebUI router backed by the shared Node HTTP adapter.
///
/// This is the migration boundary for EX-10/NX-10: the browser surface fetches
/// the canonical manifest/snapshot endpoints and submits typed commands through
/// the same adapter used by native and programmatic clients.
pub fn create_app_web_router_with_node(
    controller: Arc<AppController>,
    node_adapter: NodeHttpAdapter,
) -> Result<Router> {
    Ok(create_app_web_router_with_auth_and_node(
        controller,
        WebUiAuth::from_process_env()?,
        Some(node_adapter),
    ))
}

fn create_app_web_router_with_auth(controller: Arc<AppController>, auth: WebUiAuth) -> Router {
    create_app_web_router_with_auth_and_node(controller, auth, None)
}

fn create_app_web_router_with_auth_and_node(
    controller: Arc<AppController>,
    auth: WebUiAuth,
    node_adapter: Option<NodeHttpAdapter>,
) -> Router {
    create_app_web_router_with_auth_node_and_owner(controller, auth, node_adapter, None)
}

fn create_app_web_router_with_auth_node_and_owner(
    controller: Arc<AppController>,
    auth: WebUiAuth,
    node_adapter: Option<NodeHttpAdapter>,
    owner_security: Option<Arc<OwnerSecurityService>>,
) -> Router {
    create_app_web_router_with_auth_node_owner_and_public_claim(
        controller,
        auth,
        node_adapter,
        owner_security,
        None,
    )
}

fn create_app_web_router_with_auth_node_owner_and_public_claim(
    controller: Arc<AppController>,
    auth: WebUiAuth,
    node_adapter: Option<NodeHttpAdapter>,
    owner_security: Option<Arc<OwnerSecurityService>>,
    public_claim: Option<Arc<PublicClaimConfig>>,
) -> Router {
    create_app_web_router_with_mutation_limiter(
        controller,
        auth,
        node_adapter,
        owner_security,
        public_claim,
        Arc::new(MutationRateLimiter::default()),
        None,
    )
}

fn create_app_web_router_with_mutation_limiter(
    controller: Arc<AppController>,
    auth: WebUiAuth,
    node_adapter: Option<NodeHttpAdapter>,
    owner_security: Option<Arc<OwnerSecurityService>>,
    public_claim: Option<Arc<PublicClaimConfig>>,
    mutation_limiter: Arc<MutationRateLimiter>,
    language_config: Option<ConfigManager>,
) -> Router {
    let auth = Arc::new(auth);
    let protected = Router::new()
        .route("/api/status", get(handle_status))
        .route("/api/peers", get(handle_peers))
        .route("/api/peers/probe", post(handle_peer_probe))
        .route(
            "/api/config",
            get(handle_get_config).post(handle_post_config),
        )
        .route("/api/blacklist", get(handle_get_blacklist))
        .route("/api/blacklist/ban", post(handle_blacklist_ban))
        .route("/api/blacklist/unban", post(handle_blacklist_unban))
        .route("/api/logs", get(handle_logs))
        .route("/ws", get(handle_ws))
        // 客户端网络与分流控制
        .route("/api/connect", post(handle_connect))
        .route("/api/disconnect", post(handle_disconnect))
        .route("/api/host", post(handle_host))
        .route("/api/stop_host", post(handle_stop_host))
        .route("/api/routing", post(handle_routing))
        .route("/api/v1/file/owner", post(file_api::handle_owner))
        .route(
            "/api/v1/file/owner/directories",
            get(file_api::handle_owner_directories),
        )
        .route("/api/v1/file/targets", get(file_api::handle_targets))
        .route("/api/v1/file/directory", get(file_api::handle_directory))
        .route("/api/v1/file/operations", post(file_api::handle_operation))
        .route("/api/v1/file/transfers", get(file_api::handle_transfers))
        .route("/api/v1/file/uploads", post(file_api::handle_upload))
        .route(
            "/api/v1/file/downloads",
            post(file_api::handle_start_download),
        )
        .route(
            "/api/v1/file/downloads/{token}",
            get(file_api::handle_download),
        )
        .route(
            "/api/v1/file/transfers/{transfer_id}/{operation_id}/pause",
            post(file_api::handle_pause),
        )
        .route(
            "/api/v1/file/transfers/{transfer_id}/{operation_id}/resume",
            post(file_api::handle_resume),
        )
        .route(
            "/api/v1/file/transfers/{transfer_id}/{operation_id}",
            delete(file_api::handle_cancel),
        )
        // 兼容接口
        .route("/api/coordinator/ban", post(handle_coordinator_ban))
        .route("/api/coordinator/unban", post(handle_coordinator_unban))
        .route(
            "/api/v1/message/support",
            get(|| async { Json(cfg!(any(target_os = "linux", target_os = "windows"))) }),
        );
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    let protected = protected.route("/api/v1/message/stream", get(message::stream));
    let protected = protected
        .with_state(controller)
        .layer(Extension(FileWebState::default()));
    let node_state = node_adapter.as_ref().map(NodeHttpAdapter::state_store);
    let protected = match node_adapter {
        Some(adapter) => protected.merge(adapter.router()),
        None => protected,
    };
    let protected = match language_config {
        Some(config) => protected
            .route(
                "/api/v1/settings/language",
                get(handle_get_language_settings).put(handle_put_language_settings),
            )
            .layer(Extension(config)),
        None => protected,
    };
    let protected = protected.route_layer(middleware::from_fn_with_state(
        ApiAuthState {
            auth: auth.clone(),
            owner: owner_security.clone(),
            public_claim: public_claim.clone(),
            mutation_limiter,
            node_state,
        },
        require_api_auth,
    ));

    let owner_routes = owner_security
        .as_ref()
        .map(|owner| owner_security_router(owner.clone(), public_claim.clone()));

    let mut app = Router::new()
        .route(
            "/",
            get(|| async { render_product_html(node_surface::NODE_APP_HTML) }),
        )
        .route("/assets/webui.css", get(handle_webui_css))
        .route("/assets/i18n.js", get(handle_i18n_js))
        .route("/assets/app.js", get(handle_node_app_js))
        .route("/assets/app.css", get(handle_node_app_css))
        .route("/assets/snapshot-worker.js", get(handle_snapshot_worker_js))
        .route("/assets/audio-worklet.js", get(handle_audio_worklet_js))
        .route("/assets/{name}", get(handle_embedded_asset))
        .merge(protected);
    if let Some(owner_routes) = owner_routes {
        app = app.merge(owner_routes);
    } else {
        app = app.route("/api/auth/login", post(handle_login));
    }
    let security_headers = SecurityHeadersState { public_claim };
    app.layer(Extension(auth))
        .layer(middleware::from_fn_with_state(
            security_headers,
            apply_security_headers,
        ))
}

/// Start the only production WebUI surface: a manifest-driven view backed by
/// the authenticated node command/state/event adapters.
pub(crate) async fn start_app_webui_with_node(
    port: u16,
    controller: Arc<AppController>,
    node_adapter: NodeHttpAdapter,
    surface_lease: SurfaceLease,
    mode: UiModeResolution,
) -> Result<tokio::task::JoinHandle<()>> {
    start_service_webui(port, controller, node_adapter, surface_lease, mode, None).await
}

use crate::runtime_process::DesktopOperator;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn serve_desktop<L: axum::serve::Listener<Addr = SocketAddr>>(
    listener: L,
    app: Router,
    surface_lease: SurfaceLease,
) -> tokio::task::JoinHandle<()> {
    tracing::info!("桌面系统服务已就绪");
    tokio::spawn(async move {
        let _surface_lease = surface_lease;
        if let Err(error) = axum::serve(listener, app).await {
            tracing::error!(%error, "桌面系统服务监听失败");
        }
    })
}

pub(crate) async fn start_service_webui(
    port: u16,
    controller: Arc<AppController>,
    node_adapter: NodeHttpAdapter,
    surface_lease: SurfaceLease,
    _mode: UiModeResolution,
    desktop_operator: Option<DesktopOperator<'_>>,
) -> Result<tokio::task::JoinHandle<()>> {
    let desktop_socket = desktop_operator.is_some();
    let (tls_config, config, mut public_claim) = if desktop_socket {
        (None, WebUiConfig::desktop_socket(port), None)
    } else {
        let tls = WebUiTlsConfig::from_process_env()?;
        let claim = PublicClaimConfig::from_process_env(tls.is_some())?;
        (
            tls,
            WebUiConfig::from_process_env_with_exposure(port, DEFAULT_WEBUI_BIND, true)?,
            claim.map(Arc::new),
        )
    };
    if !desktop_socket {
        config.validate_runtime_exposure()?;
    }
    let mut rustls_config = match (&tls_config, &public_claim) {
        (Some(tls), Some(claim)) => Some(
            tls.rustls_config(claim.host())
                .await
                .context("WebUI 直接 HTTPS 配置失败")?,
        ),
        (Some(_), None) => unreachable!("direct TLS requires a validated public origin"),
        (None, _) => None,
    };
    let addr = config.socket_addr();
    let fallback_to_v4 =
        std::env::var_os(ENV_WEBUI_BIND).is_none() && addr.ip() == IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED);
    let owner_config = ConfigManager::new().context("无法读取节点所有者配置目录")?;
    let mut renewal = None;

    let (local_addr, listener) = if desktop_operator.is_some() {
        (addr, None)
    } else if addr.port() != 0 {
        if config.is_remote() && public_claim.is_none() {
            match AutomaticTls::discover(addr, owner_config.config_dir()) {
                Ok(Some(automatic)) => match automatic.load_or_issue().await {
                    Ok((tls, expires)) => {
                        public_claim = Some(Arc::new(automatic.claim.clone()));
                        rustls_config = Some(tls.clone());
                        renewal = Some((automatic, tls, expires));
                    }
                    Err(error) => {
                        tracing::warn!(%error, "自动 TLS 不可用，改用公网 HTTP");
                    }
                },
                Ok(None) => tracing::info!("没有可供自动签发的公网域名，使用 HTTP"),
                Err(error) => tracing::warn!(%error, "自动 TLS 配置不可用，改用公网 HTTP"),
            }
        }
        if addr.ip().is_loopback() {
            anyhow::bail!("WebUI 拒绝绑定回环地址 {addr}；不存在回环监听例外");
        }
        let listener = bind_dual_stack_tcp(addr, fallback_to_v4)
            .with_context(|| format!("WebUI 无法监听 {addr}"))?;
        let local_addr = listener.local_addr().context("读取 WebUI 监听地址失败")?;
        (local_addr, Some(listener))
    } else {
        if addr.ip().is_loopback() {
            anyhow::bail!("WebUI 拒绝绑定回环地址 {addr}；不存在回环监听例外");
        }
        let listener = bind_dual_stack_tcp(addr, fallback_to_v4)
            .with_context(|| format!("WebUI 无法监听 {addr}"))?;
        let local_addr = listener.local_addr().context("读取 WebUI 监听地址失败")?;
        if config.is_remote() && public_claim.is_none() {
            match AutomaticTls::discover(local_addr, owner_config.config_dir()) {
                Ok(Some(automatic)) => match automatic.load_or_issue().await {
                    Ok((tls, expires)) => {
                        public_claim = Some(Arc::new(automatic.claim.clone()));
                        rustls_config = Some(tls.clone());
                        renewal = Some((automatic, tls, expires));
                    }
                    Err(error) => {
                        tracing::warn!(%error, "自动 TLS 不可用，改用公网 HTTP");
                    }
                },
                Ok(None) => tracing::info!("没有可供自动签发的公网域名，使用 HTTP"),
                Err(error) => tracing::warn!(%error, "自动 TLS 配置不可用，改用公网 HTTP"),
            }
        }
        (local_addr, Some(listener))
    };
    let owner_security = OwnerSecurityService::open(
        &owner_config,
        local_addr.port(),
        public_claim.as_ref().map(|claim| claim.origin()),
        node_adapter.durable_audit(),
    )
    .context("无法读取节点所有者配置")?;
    let owner = Arc::new(owner_security);
    let fallback = if renewal.is_some() || (config.is_remote() && public_claim.is_none()) {
        Some(
            create_app_web_router_with_mutation_limiter(
                controller.clone(),
                config.auth().clone(),
                Some(node_adapter.clone()),
                Some(owner.clone()),
                None,
                Arc::new(MutationRateLimiter::default()),
                Some(owner_config.clone()),
            )
            .layer(middleware::from_fn(verify_public_http_origin)),
        )
    } else {
        None
    };
    let app = create_app_web_router_with_mutation_limiter(
        controller.clone(),
        config.auth().clone(),
        Some(node_adapter),
        Some(owner),
        public_claim.clone(),
        Arc::new(MutationRateLimiter::default()),
        Some(owner_config),
    );

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    message::spawn_supervisor(controller.clone());

    if let Some(operator) = desktop_operator {
        let app = app.layer(Extension(ConnectInfo(local_addr)));
        return match operator {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            DesktopOperator::Unix(uid) => Ok(serve_desktop(
                unix_desktop::DesktopListener::bind(uid, addr)?,
                app,
                surface_lease,
            )),
            #[cfg(windows)]
            DesktopOperator::Windows(sid) => Ok(serve_desktop(
                windows_desktop::DesktopListener::bind(sid, addr)?,
                app,
                surface_lease,
            )),
            #[allow(unreachable_patterns)]
            _ => {
                drop((app, surface_lease));
                anyhow::bail!("当前平台不支持配置的桌面服务用户")
            }
        };
    }

    let display_http = public_http_url(local_addr);
    let displayed_url = if let Some(claim) = &public_claim {
        claim.origin_string().to_owned()
    } else if fallback.is_some() {
        display_http.clone()
    } else {
        http_url(local_addr)
    };
    tracing::info!(
        listen = %local_addr,
        "fuckipv6 统一控制台已启动: {displayed_url}"
    );
    if public_claim.is_none() && fallback.is_some() {
        tracing::warn!("公网 WebUI 使用明文 HTTP，密码和会话不会加密");
    }
    let listener = listener.context("缺少 WebUI 监听器")?;
    let listeners = if let Some(tls) = rustls_config {
        let listener = listener.into_std()?;
        let http = if renewal.is_some() {
            Some(listener.try_clone()?)
        } else {
            None
        };
        let handle = axum_server::Handle::new();
        let https = axum_server::from_tcp_rustls(listener, tls)?.handle(handle.clone());
        (None, Some((https, handle, http)))
    } else {
        (Some(listener), None)
    };

    let handle = tokio::spawn(async move {
        // The caller must acquire this lease before constructing a WebUI. Keep
        // it in the listener task so the runtime directory cannot admit another
        // WebUI until this server has actually stopped.
        let _surface_lease = surface_lease;
        let result = async {
            if let Some((server, stop, http)) = listeners.1 {
                let https = server.serve(app.into_make_service_with_connect_info::<SocketAddr>());
                if let (Some((automatic, live, expires)), Some(http), Some(fallback)) =
                    (renewal, http, fallback)
                {
                    tokio::pin!(https);
                    tokio::select! {
                        result = &mut https => return result,
                        () = automatic.renew(live, expires) => {}
                    }
                    stop.shutdown();
                    https.await?;
                    tracing::warn!(
                        "自动 TLS 证书已经过期，公网 WebUI 改用明文 HTTP: {display_http}"
                    );
                    return axum::serve(
                        tokio::net::TcpListener::from_std(http)?,
                        fallback.into_make_service_with_connect_info::<SocketAddr>(),
                    )
                    .await;
                }
                return https.await;
            }
            axum::serve(
                listeners.0.expect("HTTP listener"),
                fallback
                    .unwrap_or(app)
                    .into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
        }
        .await;
        if let Err(err) = result {
            tracing::error!("WebUI 服务发生错误: {err}");
        }
    });

    Ok(handle)
}

pub(super) fn bind_dual_stack_tcp(
    addr: SocketAddr,
    fallback_to_v4: bool,
) -> std::io::Result<tokio::net::TcpListener> {
    match bind_tcp_socket(addr) {
        Ok(listener) => Ok(listener),
        Err(error)
            if fallback_to_v4
                && addr.ip() == IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
                && is_ipv6_unavailable_error(&error) =>
        {
            let v4_addr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), addr.port());
            tracing::warn!(
                %error,
                ipv6_addr = %addr,
                fallback_addr = %v4_addr,
                "当前主机不支持 IPv6 监听，回退到 IPv4 通配地址"
            );
            bind_tcp_socket(v4_addr)
        }
        Err(error) => Err(error),
    }
}

fn bind_tcp_socket(addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};

    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if matches!(addr, SocketAddr::V6(v6) if v6.ip().is_unspecified()) {
        // 显式关闭 IPV6_V6ONLY，确保 Windows 以及开启 bindv6only=1 的 Linux
        // 主机均能通过单个 [::]:port 套接字同时接受 IPv4 与 IPv6 连接。
        if let Err(error) = socket.set_only_v6(false) {
            tracing::warn!(%error, %addr, "无法开启 IPv6/IPv4 双栈模式，继续尝试监听");
        }
    }
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    tokio::net::TcpListener::from_std(socket.into())
}

fn is_ipv6_unavailable_error(error: &std::io::Error) -> bool {
    if matches!(
        error.kind(),
        std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
    ) {
        return true;
    }
    #[cfg(unix)]
    if matches!(
        error.raw_os_error(),
        Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::ENOPROTOOPT)
    ) {
        return true;
    }
    #[cfg(windows)]
    if matches!(error.raw_os_error(), Some(10047 | 10043 | 10049)) {
        return true;
    }
    false
}

fn public_http_url(addr: SocketAddr) -> String {
    // A hostname that has previously served HTTPS may still be subject to HSTS.
    if addr.ip().is_unspecified() {
        format!("http://<服务器IP>:{}", addr.port())
    } else {
        http_url(addr)
    }
}

#[derive(Clone)]
struct ApiAuthState {
    auth: Arc<WebUiAuth>,
    owner: Option<Arc<OwnerSecurityService>>,
    public_claim: Option<Arc<PublicClaimConfig>>,
    mutation_limiter: Arc<MutationRateLimiter>,
    node_state: Option<NodeStateStore>,
}

async fn attach_owner_command_context(
    state: &ApiAuthState,
    request: &mut axum::extract::Request,
    source: &str,
    session: Option<&AuthenticatedOwnerSession>,
) {
    let Some(node_state) = &state.node_state else {
        return;
    };
    let snapshot = node_state.snapshot().await;
    let context = match session {
        Some(session) => NodeCommandContext::owner_session_for_snapshot(
            &snapshot,
            source,
            session.recently_authenticated(unix_time_ms()),
        ),
        // Test and explicitly disabled-auth routers do not carry a WebUI owner
        // service. Their loopback caller remains the local OS owner.
        None => NodeCommandContext::local_owner_for_snapshot(&snapshot, source),
    };
    request.extensions_mut().insert(context);
}

async fn require_api_auth(
    State(state): State<ApiAuthState>,
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    let connect_ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(remote)| remote.ip());
    let is_public = (state.owner.is_some() || state.public_claim.is_some())
        && is_public_request(state.public_claim.as_deref(), connect_ip, &request);
    let is_mutation = request_is_mutation(&request);

    if is_public {
        let Some(peer) = connect_ip else {
            return unauthorized_response("公网管理 API 缺少可信来源");
        };
        let client_ip =
            match authorize_public_request(state.public_claim.as_deref(), peer, &request) {
                Ok(client_ip) => client_ip,
                Err(_) => return unauthorized_response("公网管理 API 来源校验失败"),
            };
        let Some(owner) = &state.owner else {
            return unauthorized_response("公网管理 API 需要节点所有者会话");
        };
        let http_origin = request.extensions().get::<PublicHttpOrigin>();
        let scope = owner_session_scope(OwnerBootstrapChannel::Public, http_origin);
        let Some(token) = owner_session_cookie_for(request.headers(), http_origin.is_some()) else {
            return unauthorized_response("公网管理 API 需要节点所有者会话");
        };
        let session = match owner.authenticate_session(scope, token) {
            Ok(session) => session,
            Err(_) => return unauthorized_response("节点所有者会话无效或已过期"),
        };
        if is_mutation {
            if let Err(retry_after) = state.mutation_limiter.check(client_ip) {
                return mutation_rate_limited_response(retry_after);
            }
        }
        attach_owner_command_context(&state, &mut request, "webui_public_owner", Some(&session))
            .await;
        return next.run(request).await;
    }

    // Production WebUI routers always carry an owner security service. Once it
    // exists, every protected control-plane request must present a valid Local
    // owner session, including requests received over loopback. There is no
    // anonymous loopback, legacy bearer, or trusted-network shortcut.
    if let Some(owner) = &state.owner {
        let Some(token) = owner_session_cookie(request.headers()) else {
            return unauthorized_response("控制面认证失败：请登录节点所有者会话");
        };
        let session = match owner.authenticate_session(OwnerBootstrapChannel::Local, token) {
            Ok(session) => session,
            Err(_) => return unauthorized_response("节点所有者会话无效或已过期"),
        };
        let requires_same_origin = is_mutation || request.headers().contains_key(header::UPGRADE);
        if requires_same_origin && !local_mutation_has_same_origin(&state, &request) {
            return forbidden_response("拒绝跨站状态变更请求：Origin 或 Sec-Fetch-Site 校验失败");
        }
        if is_mutation {
            let source_ip = connect_ip.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
            if let Err(retry_after) = state.mutation_limiter.check(source_ip) {
                return mutation_rate_limited_response(retry_after);
            }
        }
        attach_owner_command_context(&state, &mut request, "webui_local_owner", Some(&session))
            .await;
        return next.run(request).await;
    }

    // Browser WebSocket clients authenticate with the same-origin owner cookie
    // checked above. Never accept credentials in URL query strings because they
    // leak into access logs, browser history, and proxy traces.
    let bearer_token = authorization_bearer_token(&request)
        .or_else(|| websocket_subprotocol_bearer_token(request.headers()));
    let bearer_authenticated = state.auth.is_required()
        && bearer_token.is_some_and(|token| state.auth.verify(token).is_ok());

    if state.auth.is_required() && !bearer_authenticated {
        return unauthorized_response("控制面认证失败：请通过 /api/auth/login 获取 Bearer Token");
    }

    if is_mutation && !bearer_authenticated && !local_mutation_has_same_origin(&state, &request) {
        return forbidden_response("拒绝跨站状态变更请求：Origin 或 Sec-Fetch-Site 校验失败");
    }

    if is_mutation {
        let source_ip = connect_ip.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        if let Err(retry_after) = state.mutation_limiter.check(source_ip) {
            return mutation_rate_limited_response(retry_after);
        }
    }

    let source = if bearer_authenticated {
        "webui_bearer_owner"
    } else {
        "webui_loopback_owner"
    };
    attach_owner_command_context(&state, &mut request, source, None).await;
    next.run(request).await
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().try_into().unwrap_or(u64::MAX))
        .unwrap_or(1)
        .max(1)
}

fn request_is_mutation(request: &axum::extract::Request) -> bool {
    !matches!(
        request.method(),
        &axum::http::Method::GET | &axum::http::Method::HEAD | &axum::http::Method::OPTIONS
    )
}

fn local_mutation_has_same_origin(state: &ApiAuthState, request: &axum::extract::Request) -> bool {
    let headers = request.headers();
    let Some(origin) = single_header_value(headers, header::ORIGIN.as_str()) else {
        return false;
    };
    let Ok(origin) = Url::parse(origin) else {
        return false;
    };
    if !origin.username().is_empty()
        || origin.password().is_some()
        || origin.query().is_some()
        || origin.fragment().is_some()
        || origin.path() != "/"
    {
        return false;
    }

    let expected_origin = if let Some(owner) = &state.owner {
        return local_password_request_allowed(owner, request);
    } else {
        let Some(host) = single_header_value(headers, header::HOST.as_str()) else {
            return false;
        };
        let Ok(expected) = Url::parse(&format!("http://{host}")) else {
            return false;
        };
        expected.origin().ascii_serialization()
    };
    if origin.origin().ascii_serialization() != expected_origin {
        return false;
    }

    match single_header_value(headers, "sec-fetch-site") {
        Some(value) => value.eq_ignore_ascii_case("same-origin"),
        None => true,
    }
}

fn single_header_value<'a>(headers: &'a HeaderMap, name: &'static str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?.trim();
    (!value.is_empty() && values.next().is_none()).then_some(value)
}

const OWNER_SESSION_COOKIE: &str = "fuckipv6_owner_session";

fn owner_session_cookie(headers: &HeaderMap) -> Option<&str> {
    owner_session_cookie_for(headers, false)
}

fn owner_session_cookie_for(headers: &HeaderMap, public_http: bool) -> Option<&str> {
    let cookie_name = owner_cookie_name(public_http);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|part| {
            let (name, value) = part.trim().split_once('=')?;
            (name == cookie_name && !value.is_empty()).then_some(value)
        })
}

fn owner_cookie_name(public_http: bool) -> &'static str {
    if public_http {
        "fuckipv6_owner_http"
    } else {
        OWNER_SESSION_COOKIE
    }
}

fn owner_session_cookie_header(
    token: &str,
    channel: OwnerBootstrapChannel,
    public_http: bool,
) -> HeaderValue {
    let attributes = match (channel, public_http) {
        (OwnerBootstrapChannel::Local, _) => "",
        (OwnerBootstrapChannel::Public, true) => "; Max-Age=43200",
        (OwnerBootstrapChannel::Public, false) => "; Max-Age=43200; Secure",
    };
    let name = owner_cookie_name(public_http);
    HeaderValue::from_str(&format!(
        "{name}={token}; HttpOnly; SameSite=Strict; Path=/{attributes}"
    ))
    .expect("owner session token is cookie-safe")
}

fn authorization_bearer_token(request: &axum::extract::Request) -> Option<&str> {
    let value = request
        .headers()
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .trim();
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then_some(token.trim())
        .filter(|token| !token.is_empty())
}

const WEBSOCKET_BEARER_PROTOCOL_PREFIX: &str = "fuckipv6.bearer.";

/// Browsers cannot attach an Authorization header to `WebSocket`. Keep legacy
/// bearer-token login usable without putting the credential in the URL by
/// carrying it in an offered WebSocket subprotocol during the HTTP upgrade.
fn websocket_subprotocol_bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all("sec-websocket-protocol")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .find_map(|protocol| {
            protocol
                .trim()
                .strip_prefix(WEBSOCKET_BEARER_PROTOCOL_PREFIX)
                .filter(|token| !token.is_empty())
        })
}

fn unauthorized_response(message: impl Into<String>) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [
            (header::WWW_AUTHENTICATE, "Bearer realm=\"fuckipv6-webui\""),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Json(ApiError {
            error: message.into(),
            code: None,
            problem: None,
        }),
    )
        .into_response()
}

fn forbidden_response(message: impl Into<String>) -> Response {
    (
        StatusCode::FORBIDDEN,
        [(header::CACHE_CONTROL, "no-store")],
        Json(ApiError {
            error: message.into(),
            code: None,
            problem: None,
        }),
    )
        .into_response()
}

fn mutation_rate_limited_response(retry_after: Duration) -> Response {
    let retry_after_secs = retry_after
        .as_secs()
        .saturating_add(u64::from(retry_after.subsec_nanos() > 0))
        .max(1);
    (
        StatusCode::TOO_MANY_REQUESTS,
        [
            (
                header::RETRY_AFTER,
                HeaderValue::from_str(&retry_after_secs.to_string())
                    .expect("retry-after seconds are a valid header value"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        Json(ApiError {
            error: "控制命令过于频繁，请稍后重试".to_string(),
            code: None,
            problem: None,
        }),
    )
        .into_response()
}

#[derive(Clone)]
struct SecurityHeadersState {
    public_claim: Option<Arc<PublicClaimConfig>>,
}

const HSTS_VALUE: &str = "max-age=31536000; includeSubDomains";
const PRODUCT_CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; script-src-attr 'none'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' data: blob:; connect-src 'self' ws: wss:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

async fn apply_security_headers(
    State(state): State<SecurityHeadersState>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let (https_transport, use_hsts) = request_https_transport(&state, &request);
    let emit_coop = https_transport || request_host_is_trustworthy_localhost(&request);
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(self), microphone=(self), display-capture=(self), geolocation=(), payment=(), usb=()"),
    );
    if emit_coop {
        headers.insert(
            "cross-origin-opener-policy",
            HeaderValue::from_static("same-origin"),
        );
    }
    headers.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    if use_hsts {
        headers.insert(
            "strict-transport-security",
            HeaderValue::from_static(HSTS_VALUE),
        );
    }
    response
}

fn request_https_transport(
    state: &SecurityHeadersState,
    request: &axum::extract::Request,
) -> (bool, bool) {
    let Some(public_claim) = &state.public_claim else {
        return (false, false);
    };
    if public_claim.direct_tls() {
        return (true, public_claim.use_hsts());
    }
    let Some(ConnectInfo(remote)) = request.extensions().get::<ConnectInfo<SocketAddr>>() else {
        return (false, false);
    };
    let authorized = public_claim
        .authorize(remote.ip(), request.method(), request.headers())
        .is_ok();
    (authorized, authorized && public_claim.use_hsts())
}

fn request_host_is_trustworthy_localhost(request: &axum::extract::Request) -> bool {
    let Some(host) = single_header_value(request.headers(), header::HOST.as_str()) else {
        return false;
    };
    let Ok(authority) = host.parse::<axum::http::uri::Authority>() else {
        return false;
    };
    let name = authority.host();
    name.eq_ignore_ascii_case("localhost")
        || name.to_ascii_lowercase().ends_with(".localhost")
        || name
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .and_then(|value| value.parse::<std::net::Ipv6Addr>().ok())
            .is_some_and(|ip| ip.is_loopback())
        || name
            .parse::<std::net::Ipv4Addr>()
            .ok()
            .is_some_and(|ip| ip.is_loopback())
}

fn render_product_html(template: &'static str) -> Response {
    let mut response = Html(template).into_response();
    response.headers_mut().insert(
        "content-security-policy",
        HeaderValue::from_static(PRODUCT_CONTENT_SECURITY_POLICY),
    );
    with_no_store(response)
}

fn with_no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[derive(Debug, Serialize)]
struct LanguageSettingsResponse {
    preference: LanguagePreference,
    supported_preferences: [LanguagePreference; 3],
    supported_locales: [Locale; 2],
}

impl LanguageSettingsResponse {
    fn new(preference: LanguagePreference) -> Self {
        Self {
            preference,
            supported_preferences: LanguagePreference::ALL,
            supported_locales: Locale::ALL,
        }
    }
}

#[derive(Debug, Deserialize)]
struct LanguageSettingsRequest {
    preference: LanguagePreference,
}

async fn handle_get_language_settings(Extension(config): Extension<ConfigManager>) -> Response {
    match config.node_language_preference() {
        Ok(preference) => Json(LanguageSettingsResponse::new(preference)).into_response(),
        Err(error) => {
            tracing::error!(%error, "读取节点语言偏好失败");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "code": "language_persistence_failed",
                    "message_key": "error.language_persistence_failed",
                })),
            )
                .into_response()
        }
    }
}

async fn handle_put_language_settings(
    Extension(config): Extension<ConfigManager>,
    Json(request): Json<LanguageSettingsRequest>,
) -> Response {
    match config.set_node_language_preference(request.preference) {
        Ok(()) => Json(LanguageSettingsResponse::new(request.preference)).into_response(),
        Err(error) => {
            tracing::error!(%error, "保存节点语言偏好失败");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "code": "language_persistence_failed",
                    "message_key": "error.language_persistence_failed",
                })),
            )
                .into_response()
        }
    }
}

async fn handle_node_app_js() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        node_surface::NODE_APP_JS,
    )
}

async fn handle_snapshot_worker_js() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        node_surface::NODE_SNAPSHOT_WORKER_JS,
    )
}

async fn handle_audio_worklet_js() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        node_surface::NODE_AUDIO_WORKLET_JS,
    )
}

async fn handle_embedded_asset(
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Response {
    if let Some(svg) = node_surface::embedded_flag_svg(&name) {
        return (
            [
                (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
                (header::CACHE_CONTROL, "public, max-age=86400"),
            ],
            svg,
        )
            .into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn handle_node_app_css() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        node_surface::NODE_APP_CSS,
    )
}

async fn handle_webui_css() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        fuckipv6_common::ui_components::complete_webui_css(),
    )
}

async fn handle_i18n_js() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        fuckipv6_common::i18n_browser::browser_runtime_script(),
    )
}

const DESKTOP_SHELL_USER_AGENT: &str = "fuckipv6-desktop-shell/1";

#[derive(Clone, Copy)]
struct DesktopOsOwner(bool);

#[derive(Clone)]
struct OwnerAccessState {
    owner: Arc<OwnerSecurityService>,
    public_claim: Option<Arc<PublicClaimConfig>>,
}

fn owner_security_router(
    owner: Arc<OwnerSecurityService>,
    public_claim: Option<Arc<PublicClaimConfig>>,
) -> Router {
    let access = OwnerAccessState {
        owner: owner.clone(),
        public_claim,
    };
    let routes = Router::new()
        .route("/api/v1/auth/session", get(handle_owner_session_status))
        .route(
            "/api/v1/auth/password/login",
            post(handle_owner_password_login),
        )
        .route(
            "/api/v1/auth/password/reauth",
            post(handle_owner_password_reauth),
        )
        .route(
            "/api/v1/auth/password",
            axum::routing::put(handle_owner_password_change),
        )
        .route("/api/v1/auth/logout", post(handle_owner_logout));
    routes
        .route(
            "/api/v1/owner/security/audit/health",
            get(handle_owner_audit_health),
        )
        .route(
            "/api/v1/owner/security/audit/export",
            post(handle_owner_audit_export),
        )
        .with_state(owner)
        .route_layer(middleware::from_fn_with_state(
            access,
            authorize_owner_access,
        ))
        .route_layer(middleware::from_fn(owner_no_store))
}

async fn authorize_owner_access(
    State(access): State<OwnerAccessState>,
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let connect_ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(remote_addr)| remote_addr.ip());
    let channel_hint = connect_ip.map(|ip| {
        if is_public_request(access.public_claim.as_deref(), Some(ip), &request) {
            OwnerBootstrapChannel::Public
        } else {
            OwnerBootstrapChannel::Local
        }
    });

    if request.uri().query().is_some() {
        return finish_owner_response(
            &access,
            connect_ip,
            channel_hint,
            &method,
            &path,
            owner_api_error(StatusCode::BAD_REQUEST, "认证凭据不得出现在 URL query 中"),
        );
    }

    let Some(remote_ip) = connect_ip else {
        return finish_owner_response(
            &access,
            None,
            None,
            &method,
            &path,
            owner_api_error(StatusCode::FORBIDDEN, "所有者请求缺少可信来源"),
        );
    };
    let (channel, source_ip) = if channel_hint == Some(OwnerBootstrapChannel::Local) {
        if (path.starts_with("/api/v1/auth/password") || path == "/api/v1/auth/logout")
            && !local_password_request_allowed(&access.owner, &request)
        {
            return finish_owner_response(
                &access,
                Some(remote_ip),
                channel_hint,
                &method,
                &path,
                owner_api_error(StatusCode::FORBIDDEN, "所有者请求来源无效"),
            );
        }
        (OwnerBootstrapChannel::Local, remote_ip)
    } else {
        let client_ip =
            match authorize_public_request(access.public_claim.as_deref(), remote_ip, &request) {
                Ok(client_ip) => client_ip,
                Err(rejection) => {
                    return finish_owner_response(
                        &access,
                        Some(remote_ip),
                        Some(OwnerBootstrapChannel::Public),
                        &method,
                        &path,
                        owner_api_error(rejection.status(), rejection.message()),
                    );
                }
            };
        (OwnerBootstrapChannel::Public, client_ip)
    };

    let desktop_shell = request
        .headers()
        .get(header::USER_AGENT)
        .is_some_and(|value| value.as_bytes() == DESKTOP_SHELL_USER_AGENT.as_bytes());
    request.extensions_mut().insert(channel);
    request.extensions_mut().insert(DesktopOsOwner(
        desktop_shell && channel == OwnerBootstrapChannel::Local,
    ));
    let response = next.run(request).await;
    finish_owner_response(
        &access,
        Some(source_ip),
        Some(channel),
        &method,
        &path,
        response,
    )
}

fn local_password_request_allowed(
    owner: &OwnerSecurityService,
    request: &axum::extract::Request,
) -> bool {
    let Ok(expected) = owner.origin_for(OwnerBootstrapChannel::Local) else {
        return false;
    };
    let Ok(expected) = Url::parse(expected) else {
        return false;
    };
    let headers = request.headers();
    let Some(host) = single_header_value(headers, header::HOST.as_str()) else {
        return false;
    };
    let Ok(authority) = host.parse::<axum::http::uri::Authority>() else {
        return false;
    };
    let allowed_host = matches!(authority.host(), "localhost" | "127.0.0.1" | "[::1]");
    allowed_host
        && authority.port_u16().unwrap_or(80) == expected.port_or_known_default().unwrap_or(80)
        && (!headers.contains_key("sec-fetch-site")
            || single_header_value(headers, "sec-fetch-site")
                .is_some_and(|value| value.eq_ignore_ascii_case("same-origin")))
        && (!headers.contains_key(header::ORIGIN)
            || single_header_value(headers, header::ORIGIN.as_str()).is_some_and(|origin| {
                Url::parse(&format!("http://{host}"))
                    .is_ok_and(|url| origin == url.origin().ascii_serialization())
            }))
}

fn finish_owner_response(
    access: &OwnerAccessState,
    source_ip: Option<IpAddr>,
    channel: Option<OwnerBootstrapChannel>,
    method: &str,
    path: &str,
    response: Response,
) -> Response {
    let status = response.status();
    match access.owner.record_bootstrap_audit(
        channel,
        source_ip,
        method,
        path,
        Some(status.as_u16()),
        owner_audit_outcome(status),
    ) {
        Ok(()) => response,
        Err(error) => {
            tracing::error!(
                error = %error,
                method,
                path,
                "所有者安全审计写入失败，控制面拒绝继续操作"
            );
            owner_api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "安全审计写入失败，控制面拒绝继续操作",
            )
        }
    }
}

fn owner_audit_outcome(status: StatusCode) -> &'static str {
    if status.is_success() {
        return "success";
    }
    match status {
        StatusCode::BAD_REQUEST => "bad_request",
        StatusCode::UNAUTHORIZED => "invalid_code",
        StatusCode::FORBIDDEN => "forbidden",
        StatusCode::NOT_FOUND => "ceremony_missing",
        StatusCode::CONFLICT => "conflict_or_closed",
        StatusCode::GONE => "permanently_closed",
        StatusCode::TOO_MANY_REQUESTS => "rate_limited",
        status if status.is_server_error() => "internal_error",
        _ => "rejected",
    }
}

#[derive(Clone)]
struct PublicHttpOrigin(Url);

fn owner_session_scope<'a>(
    channel: OwnerBootstrapChannel,
    origin: Option<&'a PublicHttpOrigin>,
) -> OwnerSessionScope<'a> {
    origin.map_or_else(
        || channel.into(),
        |origin| OwnerSessionScope::PublicHttp(&origin.0),
    )
}

fn is_public_request(
    claim: Option<&PublicClaimConfig>,
    peer: Option<IpAddr>,
    request: &axum::extract::Request,
) -> bool {
    request.extensions().get::<PublicHttpOrigin>().is_some()
        || claim.is_some_and(PublicClaimConfig::direct_tls)
        || public_claim::has_forwarding_headers(request.headers())
        || peer.is_some_and(|ip| !ip.to_canonical().is_loopback())
}

fn authorize_public_request(
    claim: Option<&PublicClaimConfig>,
    peer: IpAddr,
    request: &axum::extract::Request,
) -> std::result::Result<IpAddr, public_claim::PublicClaimRejection> {
    if request.extensions().get::<PublicHttpOrigin>().is_some() {
        return Ok(peer);
    }
    claim
        .ok_or(public_claim::PublicClaimRejection::Forbidden(
            "公网管理需要已验证的传输边界",
        ))?
        .authorize(peer, request.method(), request.headers())
}

async fn verify_public_http_origin(
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    let result = public_claim::direct_http_origin(
        request.headers(),
        request_is_mutation(&request)
            || request.uri().path() == "/ws"
            || request.headers().contains_key(header::UPGRADE),
    );
    let origin = match result {
        Ok(origin) => origin,
        Err(error) => return owner_api_error(error.status(), error.message()),
    };
    request.extensions_mut().insert(PublicHttpOrigin(origin));
    next.run(request).await
}

async fn owner_no_store(request: axum::extract::Request, next: Next) -> Response {
    with_no_store(next.run(request).await)
}

fn owner_api_error(status: StatusCode, message: impl Into<String>) -> Response {
    owner_api_error_with_code(status, None, message)
}

fn owner_api_error_with_code(
    status: StatusCode,
    code: Option<&'static str>,
    message: impl Into<String>,
) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(ApiError {
            error: message.into(),
            code,
            problem: None,
        }),
    )
        .into_response()
}

fn owner_service_error(error: OwnerSecurityError) -> Response {
    let status = match &error {
        OwnerSecurityError::AlreadyInitialized | OwnerSecurityError::CeremonyInProgress => {
            StatusCode::CONFLICT
        }
        OwnerSecurityError::InvalidBootstrapCode => StatusCode::UNAUTHORIZED,
        OwnerSecurityError::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        OwnerSecurityError::CeremonyMissing
        | OwnerSecurityError::AuthenticationCeremonyMissing
        | OwnerSecurityError::PasskeyNotFound => StatusCode::NOT_FOUND,
        OwnerSecurityError::InvalidSession => StatusCode::UNAUTHORIZED,
        OwnerSecurityError::IncorrectPassword => StatusCode::FORBIDDEN,
        OwnerSecurityError::InvalidPassword => StatusCode::BAD_REQUEST,
        OwnerSecurityError::RecentAuthenticationRequired
        | OwnerSecurityError::AuditExportConfirmationRequired => StatusCode::FORBIDDEN,
        OwnerSecurityError::PasskeyAlreadyExists
        | OwnerSecurityError::PasskeyAlreadyRevoked
        | OwnerSecurityError::PasskeyLimitReached
        | OwnerSecurityError::LastPasskey => StatusCode::CONFLICT,
        OwnerSecurityError::InvalidPasskeyLabel
        | OwnerSecurityError::InvalidAuditExportFilter(_) => StatusCode::BAD_REQUEST,
        OwnerSecurityError::NotInitialized | OwnerSecurityError::RecoveryNotConfirmed => {
            StatusCode::BAD_REQUEST
        }
        OwnerSecurityError::CorruptState | OwnerSecurityError::Internal(_) => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    };
    let code = match &error {
        OwnerSecurityError::AlreadyInitialized => "already_initialized",
        OwnerSecurityError::InvalidBootstrapCode => "invalid_bootstrap_code",
        OwnerSecurityError::RateLimited => "rate_limited",
        OwnerSecurityError::CeremonyInProgress => "ceremony_in_progress",
        OwnerSecurityError::CeremonyMissing => "registration_ceremony_missing",
        OwnerSecurityError::AuthenticationCeremonyMissing => "authentication_ceremony_missing",
        OwnerSecurityError::NotInitialized => "owner_not_initialized",
        OwnerSecurityError::InvalidSession => "invalid_session",
        OwnerSecurityError::IncorrectPassword => "incorrect_password",
        OwnerSecurityError::InvalidPassword => "invalid_password",
        OwnerSecurityError::RecentAuthenticationRequired => "recent_authentication_required",
        OwnerSecurityError::AuditExportConfirmationRequired => "audit_export_confirmation_required",
        OwnerSecurityError::PasskeyNotFound => "passkey_not_found",
        OwnerSecurityError::PasskeyAlreadyExists => "passkey_already_exists",
        OwnerSecurityError::PasskeyAlreadyRevoked => "passkey_already_revoked",
        OwnerSecurityError::PasskeyLimitReached => "passkey_limit_reached",
        OwnerSecurityError::InvalidPasskeyLabel => "invalid_passkey_label",
        OwnerSecurityError::InvalidAuditExportFilter(_) => "invalid_audit_export_filter",
        OwnerSecurityError::LastPasskey => "last_passkey",
        OwnerSecurityError::RecoveryNotConfirmed => "recovery_not_confirmed",
        OwnerSecurityError::CorruptState => "owner_state_corrupt",
        OwnerSecurityError::Internal(_) => "owner_internal",
    };
    owner_api_error_with_code(status, Some(code), error.to_string())
}

#[derive(Deserialize)]
struct AuditExportRequest {
    confirmed: bool,
    #[serde(default)]
    filter: AuditExportFilter,
}

#[derive(Serialize)]
struct OwnerSessionStatusResponse {
    authenticated: bool,
    password_configured: bool,
    passwordless_login: bool,
    desktop_os_owner: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    channel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at_unix_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_authenticated_at_unix_ms: Option<u64>,
}

fn owner_session_status(
    session: Option<&AuthenticatedOwnerSession>,
    expected_origin: Option<&str>,
    password_configured: bool,
) -> OwnerSessionStatusResponse {
    match session {
        Some(session) => OwnerSessionStatusResponse {
            authenticated: true,
            password_configured,
            passwordless_login: !password_configured,
            desktop_os_owner: false,
            expected_origin: expected_origin.map(ToString::to_string),
            credential_id: session
                .credential_id
                .as_ref()
                .map(|id| id.as_str().to_string()),
            channel: Some(session.channel.as_str().to_string()),
            expires_at_unix_ms: Some(session.expires_at_unix_ms),
            last_authenticated_at_unix_ms: Some(session.last_authenticated_at_unix_ms),
        },
        None => OwnerSessionStatusResponse {
            authenticated: false,
            password_configured,
            passwordless_login: !password_configured,
            desktop_os_owner: false,
            expected_origin: expected_origin.map(ToString::to_string),
            credential_id: None,
            channel: None,
            expires_at_unix_ms: None,
            last_authenticated_at_unix_ms: None,
        },
    }
}

fn issued_owner_session_response(
    channel: OwnerBootstrapChannel,
    issued: IssuedOwnerSession,
    expected_origin: &str,
    password_configured: bool,
    desktop_os_owner: bool,
) -> Response {
    let cookie = owner_session_cookie_header(
        issued.token.as_str(),
        channel,
        channel == OwnerBootstrapChannel::Public && expected_origin.starts_with("http://"),
    );
    let mut body = owner_session_status(
        Some(&issued.session),
        Some(expected_origin),
        password_configured,
    );
    body.desktop_os_owner = desktop_os_owner;
    let mut response = (StatusCode::OK, Json(body)).into_response();
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    response
}

#[derive(Deserialize)]
struct OwnerPasswordRequest {
    password: Option<String>,
}

#[derive(Deserialize)]
struct OwnerPasswordChangeRequest {
    current_password: Option<String>,
    // A missing field must not silently clear a password.
    new_password: Option<String>,
}

async fn handle_owner_password_login(
    State(owner): State<Arc<OwnerSecurityService>>,
    Extension(channel): Extension<OwnerBootstrapChannel>,
    http_origin: Option<Extension<PublicHttpOrigin>>,
    Json(request): Json<OwnerPasswordRequest>,
) -> Response {
    owner_password_authenticate(
        owner,
        channel,
        http_origin.map(|Extension(origin)| origin),
        request,
        None,
    )
    .await
}

async fn handle_owner_password_reauth(
    State(owner): State<Arc<OwnerSecurityService>>,
    Extension(channel): Extension<OwnerBootstrapChannel>,
    http_origin: Option<Extension<PublicHttpOrigin>>,
    headers: HeaderMap,
    Json(request): Json<OwnerPasswordRequest>,
) -> Response {
    let Some(token) = owner_session_cookie_for(&headers, http_origin.is_some()) else {
        return owner_service_error(OwnerSecurityError::InvalidSession);
    };
    owner_password_authenticate(
        owner,
        channel,
        http_origin.map(|Extension(origin)| origin),
        request,
        Some(token.to_owned()),
    )
    .await
}

async fn owner_password_authenticate(
    owner: Arc<OwnerSecurityService>,
    channel: OwnerBootstrapChannel,
    http_origin: Option<PublicHttpOrigin>,
    request: OwnerPasswordRequest,
    token: Option<String>,
) -> Response {
    run_owner_password_operation(move || {
        let scope = owner_session_scope(channel, http_origin.as_ref());
        let issued = owner.authenticate_with_password(
            scope,
            request.password.as_deref(),
            token.as_deref(),
        )?;
        Ok(issued_owner_session_response(
            channel,
            issued,
            owner.origin_for(scope)?,
            owner.password_configured()?,
            false,
        ))
    })
    .await
}

async fn handle_owner_password_change(
    State(owner): State<Arc<OwnerSecurityService>>,
    Extension(channel): Extension<OwnerBootstrapChannel>,
    http_origin: Option<Extension<PublicHttpOrigin>>,
    headers: HeaderMap,
    Json(request): Json<OwnerPasswordChangeRequest>,
) -> Response {
    let Some(token) =
        owner_session_cookie_for(&headers, http_origin.is_some()).map(ToOwned::to_owned)
    else {
        return owner_service_error(OwnerSecurityError::InvalidSession);
    };
    run_owner_password_operation(move || {
        let Some(new_password) = request.new_password.as_deref() else {
            return Err(OwnerSecurityError::InvalidPassword);
        };
        let configured = !new_password.is_empty();
        let origin = owner.origin_for(owner_session_scope(channel, http_origin.as_deref()))?;
        let issued = owner.set_password(
            owner_session_scope(channel, http_origin.as_deref()),
            &token,
            request.current_password.as_deref(),
            configured.then_some(new_password),
        )?;
        Ok(issued_owner_session_response(
            channel, issued, origin, configured, false,
        ))
    })
    .await
}

async fn run_owner_password_operation(
    operation: impl FnOnce() -> std::result::Result<Response, OwnerSecurityError> + Send + 'static,
) -> Response {
    match tokio::task::spawn_blocking(operation).await {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => owner_service_error(error),
        Err(error) => owner_service_error(OwnerSecurityError::Internal(error.into())),
    }
}

fn clear_owner_session_cookie(
    response: &mut Response,
    channel: OwnerBootstrapChannel,
    public_http: bool,
) {
    let secure = (matches!(channel, OwnerBootstrapChannel::Public) && !public_http)
        .then_some("; Secure")
        .unwrap_or_default();
    let name = owner_cookie_name(public_http);
    let cookie = HeaderValue::from_str(&format!(
        "{name}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure}"
    ))
    .expect("owner session clear cookie is valid");
    response.headers_mut().insert(header::SET_COOKIE, cookie);
}

async fn handle_owner_audit_health(
    State(owner): State<Arc<OwnerSecurityService>>,
    Extension(channel): Extension<OwnerBootstrapChannel>,
    http_origin: Option<Extension<PublicHttpOrigin>>,
    headers: HeaderMap,
) -> Response {
    let Some(token) = owner_session_cookie_for(&headers, http_origin.is_some()) else {
        return owner_api_error(StatusCode::UNAUTHORIZED, "所有者会话缺失或已过期");
    };
    if let Err(error) =
        owner.authenticate_session(owner_session_scope(channel, http_origin.as_deref()), token)
    {
        return owner_service_error(error);
    }
    (StatusCode::OK, Json(owner.audit_health())).into_response()
}

async fn handle_owner_audit_export(
    State(owner): State<Arc<OwnerSecurityService>>,
    Extension(channel): Extension<OwnerBootstrapChannel>,
    http_origin: Option<Extension<PublicHttpOrigin>>,
    headers: HeaderMap,
    Json(request): Json<AuditExportRequest>,
) -> Response {
    let Some(token) = owner_session_cookie_for(&headers, http_origin.is_some()) else {
        return owner_api_error(StatusCode::UNAUTHORIZED, "所有者会话缺失或已过期");
    };
    match owner.export_audit(
        owner_session_scope(channel, http_origin.as_deref()),
        token,
        request.confirmed,
        &request.filter,
    ) {
        Ok(bundle) => {
            let mut response = (StatusCode::OK, Json(bundle)).into_response();
            response.headers_mut().insert(
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static(
                    "attachment; filename=\"owner-security-audit-export.json\"",
                ),
            );
            response
        }
        Err(error) => owner_service_error(error),
    }
}

async fn handle_owner_session_status(
    State(owner): State<Arc<OwnerSecurityService>>,
    Extension(channel): Extension<OwnerBootstrapChannel>,
    http_origin: Option<Extension<PublicHttpOrigin>>,
    Extension(DesktopOsOwner(local_os_owner)): Extension<DesktopOsOwner>,
    headers: HeaderMap,
) -> Response {
    let session = owner_session_cookie_for(&headers, http_origin.is_some()).and_then(|token| {
        owner
            .authenticate_session(owner_session_scope(channel, http_origin.as_deref()), token)
            .ok()
    });
    let expected_origin =
        match owner.origin_for(owner_session_scope(channel, http_origin.as_deref())) {
            Ok(origin) => origin,
            Err(error) => return owner_service_error(error),
        };
    let configured = match owner.password_configured() {
        Ok(configured) => configured,
        Err(OwnerSecurityError::NotInitialized) => false,
        Err(error) => return owner_service_error(error),
    };
    if local_os_owner && channel == OwnerBootstrapChannel::Local {
        let desktop_session_is_fresh = session
            .as_ref()
            .is_some_and(|session| session.recently_authenticated(unix_time_ms()));
        if !desktop_session_is_fresh {
            let previous_token = session
                .as_ref()
                .and_then(|_| owner_session_cookie_for(&headers, http_origin.is_some()));
            let issued = match owner.issue_local_os_owner_session(previous_token) {
                Ok(issued) => issued,
                Err(error) => return owner_service_error(error),
            };
            return issued_owner_session_response(
                channel,
                issued,
                expected_origin,
                configured,
                true,
            );
        }
        let mut status = owner_session_status(session.as_ref(), Some(expected_origin), configured);
        status.desktop_os_owner = true;
        return Json(status).into_response();
    }
    if channel == OwnerBootstrapChannel::Local && !configured && session.is_none() {
        return owner_password_authenticate(
            owner,
            channel,
            None,
            OwnerPasswordRequest { password: None },
            None,
        )
        .await;
    }
    Json(owner_session_status(
        session.as_ref(),
        Some(expected_origin),
        configured,
    ))
    .into_response()
}

async fn handle_owner_logout(
    State(owner): State<Arc<OwnerSecurityService>>,
    Extension(channel): Extension<OwnerBootstrapChannel>,
    http_origin: Option<Extension<PublicHttpOrigin>>,
    headers: HeaderMap,
) -> Response {
    let result = owner_session_cookie_for(&headers, http_origin.is_some())
        .map(|token| owner.logout(owner_session_scope(channel, http_origin.as_deref()), token))
        .transpose();
    match result {
        Ok(_) => {
            let mut response = StatusCode::NO_CONTENT.into_response();
            clear_owner_session_cookie(&mut response, channel, http_origin.is_some());
            response
        }
        Err(error) => owner_service_error(error),
    }
}

#[derive(Debug, Deserialize)]
struct ProbePeerRequest {
    target: String,
    #[serde(default = "default_probe_timeout_ms")]
    timeout_ms: u64,
}

fn default_probe_timeout_ms() -> u64 {
    1_500
}

#[derive(Debug, Serialize)]
struct ApiError {
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<Box<NodeProblem>>,
}

type ApiResult<T> = Result<Json<T>, (StatusCode, Json<ApiError>)>;

fn api_error(status: StatusCode, message: impl Into<String>) -> (StatusCode, Json<ApiError>) {
    api_error_with_problem(status, message, None)
}

fn api_error_with_problem(
    status: StatusCode,
    message: impl Into<String>,
    problem: Option<NodeProblem>,
) -> (StatusCode, Json<ApiError>) {
    (
        status,
        Json(ApiError {
            error: message.into(),
            code: None,
            problem: problem.map(Box::new),
        }),
    )
}

fn controller_problem(error: &anyhow::Error) -> Option<NodeProblem> {
    error
        .downcast_ref::<AppControllerError>()
        .map(|error| error.problem().clone())
}

fn api_error_from_controller(
    message: impl Into<String>,
    error: &anyhow::Error,
) -> (StatusCode, Json<ApiError>) {
    let problem = controller_problem(error);
    let status = problem
        .as_ref()
        .map(|problem| status_for_node_problem(problem.code))
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    api_error_with_problem(status, message, problem)
}

fn api_error_from_app_controller(
    message: impl Into<String>,
    error: &AppControllerError,
) -> (StatusCode, Json<ApiError>) {
    let problem = error.problem().clone();
    api_error_with_problem(
        status_for_node_problem(problem.code),
        message,
        Some(problem),
    )
}

fn status_for_node_problem(code: NodeProblemCode) -> StatusCode {
    match code {
        NodeProblemCode::AuthenticationRequired => StatusCode::UNAUTHORIZED,
        NodeProblemCode::InvalidRequest => StatusCode::BAD_REQUEST,
        NodeProblemCode::NotFound => StatusCode::NOT_FOUND,
        NodeProblemCode::Conflict | NodeProblemCode::Cancelled => StatusCode::CONFLICT,
        NodeProblemCode::Unsupported => StatusCode::UNPROCESSABLE_ENTITY,
        NodeProblemCode::Unavailable | NodeProblemCode::ResourceExhausted => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        NodeProblemCode::PermissionDenied => StatusCode::FORBIDDEN,
        NodeProblemCode::TimedOut => StatusCode::GATEWAY_TIMEOUT,
        NodeProblemCode::Internal => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

async fn handle_peer_probe(
    State(ctrl): State<Arc<AppController>>,
    Json(payload): Json<ProbePeerRequest>,
) -> Result<Json<crate::p2p::connection::PeerProbeOutcome>, (StatusCode, Json<ApiError>)> {
    ctrl.probe_peer(payload.target, payload.timeout_ms)
        .await
        .map(Json)
        .map_err(|error| {
            if controller_problem(&error).is_some() {
                api_error_from_controller(format!("Peer 探测失败: {error:#}"), &error)
            } else {
                api_error(StatusCode::BAD_GATEWAY, format!("Peer 探测失败: {error:#}"))
            }
        })
}

async fn handle_status(
    State(ctrl): State<Arc<AppController>>,
    Extension(auth): Extension<Arc<WebUiAuth>>,
) -> Json<serde_json::Value> {
    let state = ctrl.get_state().await;
    let online_count = if state.runtime_available {
        state.peers.len()
    } else if state.coordinator_active {
        state.coordinator_online_clients
    } else {
        0
    };

    Json(serde_json::json!({
        "service": "fuckipv6-unified",
        "online_clients": online_count,
        "traffic": state.coordinator_traffic,
        "runtime_available": state.runtime_available,
        "runtime_p2p_addr": state.runtime_p2p_addr,
        "runtime_traffic": state.runtime_traffic,
        "auth_required": auth.is_required(),
        "status": state.status,
        "virtual_ipv6": state.virtual_ipv6,
        "virtual_ipv4": state.virtual_ipv4,
        "routing_mode": state.routing_mode,
        "exit_node": state.exit_node,
        "is_exit_node": state.is_exit_node,
        "connected_target": state.connected_target,
        "hosting_ticket": state.hosting_ticket,
        "network_name": state.network_name,
        "networks": state.networks,
        "peers": state.peers,
        "coordinator_active": state.coordinator_active,
        "coordinator_signaling_addr": state.coordinator_signaling_addr,
        "coordinator_relay_addr": state.coordinator_relay_addr,
        "coordinator_online_clients": state.coordinator_online_clients,
        "coordinator_traffic": state.coordinator_traffic,
        "coordinator_peers": state.coordinator_peers,
        "coordinator_blacklist": state.coordinator_blacklist,
        "logs": state.logs,
    }))
}

async fn handle_peers(State(ctrl): State<Arc<AppController>>) -> Json<Vec<PeerSnapshot>> {
    Json(ctrl.get_peers_snapshots().await)
}

async fn handle_get_config(State(ctrl): State<Arc<AppController>>) -> ApiResult<NetworkConfigDto> {
    ctrl.get_network_config()
        .await
        .map(Json)
        .map_err(|error| api_error_from_app_controller("读取网段配置失败", &error))
}

async fn handle_post_config(
    State(ctrl): State<Arc<AppController>>,
    Json(req): Json<UpdateNetworkConfigRequest>,
) -> (StatusCode, Json<NetworkConfigApiResponse>) {
    match ctrl.update_network_config(req).await {
        Ok(dto) => (
            StatusCode::OK,
            Json(NetworkConfigApiResponse {
                success: true,
                message: "虚拟专网地址池参数已更新并实时生效".to_string(),
                data: Some(dto),
            }),
        ),
        Err(e) => (
            status_for_node_problem(e.problem().code),
            Json(NetworkConfigApiResponse {
                success: false,
                message: format!("更新网段失败: {e:#}"),
                data: None,
            }),
        ),
    }
}

async fn handle_get_blacklist(State(ctrl): State<Arc<AppController>>) -> ApiResult<Vec<String>> {
    ctrl.get_blacklist()
        .await
        .map(Json)
        .map_err(|error| api_error_from_app_controller("读取黑名单失败", &error))
}

async fn update_legacy_blacklist(
    ctrl: &AppController,
    client_id: &str,
    ban: bool,
) -> Result<crate::node::NodeBlacklistSnapshot, (StatusCode, Json<ApiError>)> {
    if client_id.is_empty() {
        let error = AppControllerError::invalid("客户端标识不能为空");
        return Err(api_error_from_app_controller(error.to_string(), &error));
    }

    let result = if ban {
        ctrl.ban_client(client_id.to_owned()).await
    } else {
        ctrl.unban_client(client_id).await
    };
    result.map_err(|error| api_error_from_app_controller(error.to_string(), &error))
}

async fn handle_blacklist_ban(
    State(ctrl): State<Arc<AppController>>,
    Json(payload): Json<BlacklistActionRequest>,
) -> ApiResult<BlacklistActionResponse> {
    let client_id = payload.client_id.trim();
    let result = update_legacy_blacklist(&ctrl, client_id, true).await?;
    let message = if result.changed {
        format!("客户端 {client_id} 已封禁")
    } else {
        format!("客户端 {client_id} 已在黑名单中")
    };
    Ok(Json(BlacklistActionResponse {
        success: true,
        message,
        blacklist: result.clients,
    }))
}

async fn handle_blacklist_unban(
    State(ctrl): State<Arc<AppController>>,
    Json(payload): Json<BlacklistActionRequest>,
) -> ApiResult<BlacklistActionResponse> {
    let client_id = payload.client_id.trim();
    let result = update_legacy_blacklist(&ctrl, client_id, false).await?;
    let message = if result.changed {
        format!("客户端 {client_id} 已解除封禁")
    } else {
        format!("客户端 {client_id} 不在黑名单中")
    };
    Ok(Json(BlacklistActionResponse {
        success: true,
        message,
        blacklist: result.clients,
    }))
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LoginRequest")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize)]
struct LoginResponse {
    success: bool,
    token: Option<String>,
    error: Option<String>,
    expires_in: Option<u64>,
    auth_required: bool,
}

impl fmt::Debug for LoginResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LoginResponse")
            .field("success", &self.success)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("error", &self.error)
            .field("expires_in", &self.expires_in)
            .field("auth_required", &self.auth_required)
            .finish()
    }
}

async fn handle_login(
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    Extension(auth): Extension<Arc<WebUiAuth>>,
    Json(req): Json<LoginRequest>,
) -> Response {
    match auth.login_from(remote_addr.ip(), &req.username, &req.password) {
        Ok(token) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(LoginResponse {
                success: true,
                token: Some(token),
                error: None,
                expires_in: Some(auth.expiration_secs()),
                auth_required: auth.is_required(),
            }),
        )
            .into_response(),
        Err(WebUiLoginError::InvalidCredentials) => (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"fuckipv6-webui\"")],
            Json(LoginResponse {
                success: false,
                token: None,
                error: Some("用户名或密码错误".to_string()),
                expires_in: None,
                auth_required: auth.is_required(),
            }),
        )
            .into_response(),
        Err(WebUiLoginError::RateLimited { retry_after }) => {
            let retry_after_secs = retry_after
                .as_secs()
                .saturating_add(u64::from(retry_after.subsec_nanos() > 0))
                .max(1);
            (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, retry_after_secs.to_string())],
                Json(LoginResponse {
                    success: false,
                    token: None,
                    error: Some("登录尝试过于频繁，请稍后重试".to_string()),
                    expires_in: None,
                    auth_required: auth.is_required(),
                }),
            )
                .into_response()
        }
        Err(WebUiLoginError::Internal) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(LoginResponse {
                success: false,
                token: None,
                error: Some("认证服务内部错误".to_string()),
                expires_in: None,
                auth_required: auth.is_required(),
            }),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct LogsQuery {
    pub service: Option<String>,
    pub lines: Option<usize>,
}

async fn handle_logs(
    State(ctrl): State<Arc<AppController>>,
    Query(params): Query<LogsQuery>,
) -> Json<LogsResponse> {
    let service = params.service.unwrap_or_else(|| "coordinator".to_string());
    let lines = params.lines.unwrap_or(100).clamp(10, 500);
    Json(ctrl.read_logs(&service, lines).await)
}

async fn handle_ws(
    ws: WebSocketUpgrade,
    State(ctrl): State<Arc<AppController>>,
    Extension(auth): Extension<Arc<WebUiAuth>>,
) -> impl IntoResponse {
    ws.protocols(["fuckipv6"])
        .on_upgrade(move |socket| ws_stream(socket, ctrl, auth))
}

async fn ws_stream(mut socket: WebSocket, ctrl: Arc<AppController>, auth: Arc<WebUiAuth>) {
    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(2));
    loop {
        ticker.tick().await;
        let snapshot = ctrl.get_unified_snapshot().await;
        let Ok(mut payload) = serde_json::to_value(snapshot) else {
            continue;
        };
        if let Some(object) = payload.as_object_mut() {
            object.insert(
                "auth_required".to_string(),
                serde_json::Value::Bool(auth.is_required()),
            );
        }
        let Ok(payload) = serde_json::to_string(&payload) else {
            continue;
        };
        if socket.send(Message::Text(payload.into())).await.is_err() {
            break;
        }
    }
}

async fn handle_connect(
    State(ctrl): State<Arc<AppController>>,
    Json(payload): Json<ConnectRequest>,
) -> ApiResult<AppUiState> {
    match ctrl
        .connect(payload.target, payload.routing_mode, payload.exit_node)
        .await
    {
        Ok(_) => Ok(Json(ctrl.get_state().await)),
        Err(e) => {
            let message = format!("连接网络失败: {e:#}");
            ctrl.log(message.clone()).await;
            Err(api_error_from_controller(message, &e))
        }
    }
}

async fn handle_disconnect(State(ctrl): State<Arc<AppController>>) -> ApiResult<AppUiState> {
    match ctrl.disconnect().await {
        Ok(_) => Ok(Json(ctrl.get_state().await)),
        Err(e) => {
            let message = format!("断开网络失败: {e:#}");
            ctrl.log(message.clone()).await;
            Err(api_error_from_controller(message, &e))
        }
    }
}

async fn handle_host(
    State(ctrl): State<Arc<AppController>>,
    Json(payload): Json<HostRequest>,
) -> ApiResult<AppUiState> {
    match ctrl.host_network(payload).await {
        Ok(_) => Ok(Json(ctrl.get_state().await)),
        Err(e) => {
            let message = format!("自建网络失败: {e:#}");
            ctrl.log(message.clone()).await;
            Err(api_error_from_controller(message, &e))
        }
    }
}

async fn handle_stop_host(State(ctrl): State<Arc<AppController>>) -> ApiResult<AppUiState> {
    match ctrl.stop_host().await {
        Ok(_) => Ok(Json(ctrl.get_state().await)),
        Err(e) => {
            let message = format!("停止自建网络失败: {e:#}");
            ctrl.log(message.clone()).await;
            Err(api_error_from_controller(message, &e))
        }
    }
}

async fn handle_coordinator_ban(
    State(ctrl): State<Arc<AppController>>,
    Json(payload): Json<BanRequest>,
) -> ApiResult<AppUiState> {
    update_legacy_blacklist(&ctrl, payload.client_id.trim(), true).await?;
    Ok(Json(ctrl.get_state().await))
}

async fn handle_coordinator_unban(
    State(ctrl): State<Arc<AppController>>,
    Json(payload): Json<BanRequest>,
) -> ApiResult<AppUiState> {
    update_legacy_blacklist(&ctrl, payload.client_id.trim(), false).await?;
    Ok(Json(ctrl.get_state().await))
}

async fn handle_routing(
    State(ctrl): State<Arc<AppController>>,
    Json(payload): Json<UpdateRoutingRequest>,
) -> ApiResult<AppUiState> {
    match ctrl
        .update_routing(payload.mode, payload.exit_node, payload.is_exit_node)
        .await
    {
        Ok(_) => Ok(Json(ctrl.get_state().await)),
        Err(e) => {
            let message = format!("路由分流策略更新失败: {e:#}");
            ctrl.log(message.clone()).await;
            Err(api_error_from_controller(message, &e))
        }
    }
}
