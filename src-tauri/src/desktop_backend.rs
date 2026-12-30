//! Adapt the OS-authenticated service transport to a private WebView origin.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use std::{future::Future, io};

use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Empty, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::process::{Command, Stdio};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;

#[cfg(unix)]
use tokio::net::UnixStream;

#[cfg(windows)]
#[path = "windows_backend.rs"]
mod windows_backend;
#[cfg(windows)]
use windows_backend::connect_service;

#[cfg(target_os = "linux")]
const SOCKET_PATH: &str = "/run/fuckipv6-desktop/control.sock";
#[cfg(target_os = "macos")]
const SOCKET_PATH: &str = "/var/run/fuckipv6-desktop/control.sock";
const COOKIE_NAME: &str = "fuckipv6_desktop_bridge";
const SERVICE_USER_AGENT: &str = "fuckipv6-desktop-shell/1";

type Body = UnsyncBoxBody<Bytes, hyper::Error>;

#[cfg(unix)]
async fn connect_service() -> std::io::Result<UnixStream> {
    let socket = UnixStream::connect(SOCKET_PATH).await?;
    if socket.peer_cred()?.uid() != 0 {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    Ok(socket)
}

struct Access {
    authority: String,
    service_authority: String,
    service_origin: String,
    token: String,
    exchanged: AtomicBool,
}

#[derive(Debug)]
enum BackendError {
    Connection(io::Error),
    Http(hyper::Error),
    Status(StatusCode),
    Timeout,
    Protocol(String),
}

impl BackendError {
    fn status(&self) -> StatusCode {
        match self {
            Self::Connection(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                StatusCode::FORBIDDEN
            }
            Self::Connection(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Timeout => StatusCode::GATEWAY_TIMEOUT,
            Self::Http(_) | Self::Status(_) | Self::Protocol(_) => StatusCode::BAD_GATEWAY,
        }
    }

    fn message(&self) -> String {
        match self {
            Self::Connection(error) => match error.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                    "未连接到桌面系统服务。请确认 fuckipv6 系统服务已运行。".into()
                }
                io::ErrorKind::PermissionDenied => {
                    "当前账户无法连接桌面系统服务。请检查安装时绑定的账户。".into()
                }
                _ => format!("无法连接桌面系统服务（{error}）。"),
            },
            Self::Http(error) => format!("桌面系统服务的响应无法读取（{error}）。"),
            Self::Status(status) => format!(
                "桌面系统服务返回 HTTP {}。请检查服务设置中的端口。",
                status.as_u16()
            ),
            Self::Timeout => "等待桌面系统服务响应超时。".into(),
            Self::Protocol(message) => format!("桌面系统服务返回了无效的端口配置（{message}）。"),
        }
    }
}

async fn probe_service<Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    authority: &str,
    connect: impl Future<Output = io::Result<Stream>>,
    deadline: Duration,
) -> Result<u16, BackendError> {
    tokio::time::timeout(deadline, async {
        let stream = connect.await.map_err(BackendError::Connection)?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(BackendError::Http)?;
        let task = tokio::spawn(connection);
        let request = Request::builder()
            .uri("/api/v1/auth/session")
            .header(header::HOST, authority)
            .header(header::CONNECTION, "close")
            .header(header::USER_AGENT, SERVICE_USER_AGENT)
            .body(Empty::<Bytes>::new())
            .expect("loopback authority is a valid header value");
        let response = sender.send_request(request).await;
        let result = match response {
            Ok(response) if response.status() == StatusCode::OK => {
                let body = response
                    .into_body()
                    .collect()
                    .await
                    .map_err(BackendError::Http)?
                    .to_bytes();
                parse_expected_port(&body)
            }
            Ok(response) => Err(BackendError::Status(response.status())),
            Err(error) => Err(BackendError::Http(error)),
        };
        task.abort();
        result
    })
    .await
    .map_err(|_| BackendError::Timeout)?
}

fn parse_expected_port(body: &[u8]) -> Result<u16, BackendError> {
    let value: serde_json::Value =
        serde_json::from_slice(body).map_err(|error| BackendError::Protocol(error.to_string()))?;
    let expected_origin = value
        .get("expected_origin")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| BackendError::Protocol("缺少 expected_origin".into()))?;
    let url = tauri::Url::parse(expected_origin)
        .map_err(|error| BackendError::Protocol(error.to_string()))?;
    url.port_or_known_default()
        .ok_or_else(|| BackendError::Protocol("expected_origin 没有端口".into()))
}

#[cfg(windows)]
use std::sync::Mutex;

#[cfg(windows)]
use std::collections::VecDeque;
#[cfg(windows)]
use std::io::{BufRead, BufReader};

#[cfg(windows)]
static STANDALONE_BACKEND: Mutex<Option<std::process::Child>> = Mutex::new(None);

#[cfg(windows)]
static STANDALONE_ACTIVE: AtomicBool = AtomicBool::new(false);

#[cfg(windows)]
static STANDALONE_BACKEND_STDERR: Mutex<Option<Arc<Mutex<VecDeque<String>>>>> =
    Mutex::new(None);

#[cfg(windows)]
pub fn shutdown_embedded_service() {
    if let Ok(mut guard) = STANDALONE_BACKEND.lock() {
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
    if STANDALONE_ACTIVE.swap(false, Ordering::AcqRel) {
        terminate_other_instances();
    }
    if let Ok(mut guard) = STANDALONE_BACKEND_STDERR.lock() {
        guard.take();
    }
}

#[cfg(not(windows))]
pub fn shutdown_embedded_service() {}

#[cfg(windows)]
fn strip_terminal_codes(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for next in chars.by_ref() {
                    if next.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        output.push(ch);
    }
    output
}

#[cfg(windows)]
fn standalone_error_details() -> String {
    std::thread::sleep(Duration::from_millis(120));
    let buffer = match STANDALONE_BACKEND_STDERR.lock() {
        Ok(guard) => guard.clone(),
        Err(_) => None,
    };
    let Some(buffer) = buffer else {
        return String::new();
    };
    let lines: Vec<String> = match buffer.lock() {
        Ok(recent) => recent.iter().rev().take(10).rev().cloned().collect(),
        Err(_) => return String::new(),
    };
    let text = strip_terminal_codes(&lines.join("\n"));
    let text = text.trim();
    let count = text.chars().count();
    if count <= 1500 {
        return text.to_string();
    }
    text.chars().skip(count - 1500).collect()
}

#[cfg(windows)]
async fn probe_local_http(port: u16) -> bool {
    let authority = format!("127.0.0.1:{port}");
    let connect = tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port));
    matches!(
        tokio::time::timeout(Duration::from_millis(800), async {
            let stream = connect.await.ok()?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .ok()?;
            let task = tokio::spawn(connection);
            let request = Request::builder()
                .uri("/api/v1/auth/session")
                .header(header::HOST, &authority)
                .header(header::CONNECTION, "close")
                .body(Empty::<Bytes>::new())
                .ok()?;
            let ok = matches!(
                sender.send_request(request).await,
                Ok(resp) if resp.status() == StatusCode::OK
            );
            task.abort();
            Some(ok)
        })
        .await,
        Ok(Some(true))
    )
}

#[cfg(windows)]
fn terminate_other_instances() {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, TerminateProcess, PROCESS_TERMINATE,
    };

    let Ok(executable) = std::env::current_exe() else {
        return;
    };
    let Some(name) = executable.file_name() else {
        return;
    };
    let Some(target) = name.to_str().map(str::to_ascii_lowercase) else {
        return;
    };
    let current = std::process::id();

    // 独立模式下 control/node/webui 会常驻。替换 exe 后它们仍是旧代码，
    // 先结束同名的其它实例，确保本次启动使用当前程序的版本。
    for _ in 0..20 {
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return;
        }
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut remaining = false;
        let mut terminated = false;
        let mut next = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
        while next {
            let length = entry
                .szExeFile
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(entry.szExeFile.len());
            let matches = String::from_utf16(&entry.szExeFile[..length])
                .map(|name| name.to_ascii_lowercase() == target)
                .unwrap_or(false);
            if entry.th32ProcessID != current && matches {
                remaining = true;
                let process = unsafe { OpenProcess(PROCESS_TERMINATE, 0, entry.th32ProcessID) };
                if !process.is_null() {
                    terminated = true;
                    unsafe { TerminateProcess(process, 1) };
                    unsafe { CloseHandle(process) };
                }
            }
            next = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
        }
        unsafe { CloseHandle(snapshot) };
        if !remaining || !terminated {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(windows)]
async fn start_standalone_windows_backend(port: u16) -> Result<tauri::Url, String> {
    STANDALONE_ACTIVE.store(true, Ordering::Release);
    if !probe_local_http(port).await {
        // 已有健康的内置后台（control/node/webui）时直接复用，避免每次启动
        // 都杀掉常驻进程做冷启动；只有没有可用后台时才清理旧实例。
        terminate_other_instances();
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let exe = std::env::current_exe()
            .map_err(|error| format!("无法定位当前程序路径（{error}）。"))?;
        let mut cmd = Command::new(&exe);
        cmd.args(["--webui", "--webui-port", &port.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW);
        let mut child = cmd
            .spawn()
            .map_err(|error| format!("无法启动内置后台服务（{error}）。"))?;
        let stderr_buffer = Arc::new(Mutex::new(VecDeque::<String>::new()));
        if let Some(stderr) = child.stderr.take() {
            let buffer = Arc::clone(&stderr_buffer);
            std::thread::spawn(move || {
                for line in BufReader::new(stderr)
                    .lines()
                    .map_while(std::result::Result::ok)
                {
                    if let Ok(mut recent) = buffer.lock() {
                        if recent.len() >= 60 {
                            recent.pop_front();
                        }
                        recent.push_back(line);
                    }
                }
            });
        }
        if let Ok(mut guard) = STANDALONE_BACKEND_STDERR.lock() {
            *guard = Some(stderr_buffer);
        }
        if let Ok(mut guard) = STANDALONE_BACKEND.lock() {
            if let Some(mut old) = guard.replace(child) {
                let _ = old.kill();
                let _ = old.wait();
            }
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
        while tokio::time::Instant::now() < deadline {
            if probe_local_http(port).await {
                break;
            }
            if let Ok(mut guard) = STANDALONE_BACKEND.lock() {
                if let Some(child) = guard.as_mut() {
                    if let Ok(Some(status)) = child.try_wait() {
                        let details = standalone_error_details();
                        return Err(if details.is_empty() {
                            format!("内置后台服务提前退出（状态：{status}）。")
                        } else {
                            format!("内置后台服务提前退出（状态：{status}）。\n{details}")
                        });
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !probe_local_http(port).await {
            let details = standalone_error_details();
            shutdown_embedded_service();
            return Err(if details.is_empty() {
                "等待内置后台服务启动超时。".into()
            } else {
                format!("等待内置后台服务启动超时。\n{details}")
            });
        }
    }
    format!("http://127.0.0.1:{port}/")
        .parse()
        .map_err(|_| "桌面客户端地址无效。".into())
}

pub async fn start(port: u16) -> Result<tauri::Url, String> {
    let authority = format!("127.0.0.1:{port}");
    let service_port = match probe_service(&authority, connect_service(), Duration::from_secs(3)).await {
        Ok(service_port) => service_port,
        Err(error) => {
            #[cfg(windows)]
            {
                let _ = error;
                return start_standalone_windows_backend(port).await;
            }
            #[cfg(not(windows))]
            {
                return Err(error.message());
            }
        }
    };
    let service_authority = format!("127.0.0.1:{service_port}");
    let service_origin = format!("http://{service_authority}");

    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .map_err(|_| "无法打开本机桌面端口。请关闭旧版客户端，或检查端口是否被占用。")?;
    let mut secret = [0; 32];
    getrandom::fill(&mut secret).map_err(|_| "无法生成桌面会话凭据")?;
    let mut token = String::with_capacity(secret.len() * 2);
    for byte in secret {
        write!(&mut token, "{byte:02x}").expect("writing to a string succeeds");
    }
    let url = format!("http://{authority}/_desktop/{token}")
        .parse()
        .map_err(|_| "桌面客户端地址无效")?;
    let access = Arc::new(Access {
        authority,
        service_authority,
        service_origin,
        token,
        exchanged: AtomicBool::new(false),
    });
    tauri::async_runtime::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let access = access.clone();
            tauri::async_runtime::spawn(async move {
                let mut builder = hyper::server::conn::http1::Builder::new();
                builder
                    .timer(hyper_util::rt::TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(5));
                let _ = builder
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |request| handle(request, access.clone())),
                    )
                    .with_upgrades()
                    .await;
            });
        }
    });
    Ok(url)
}

async fn handle(
    mut request: Request<Incoming>,
    access: Arc<Access>,
) -> Result<Response<Body>, std::convert::Infallible> {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok());
    if host != Some(access.authority.as_str()) || request.uri().authority().is_some() {
        return Ok(empty_response(StatusCode::FORBIDDEN));
    }
    if request.uri().path().starts_with("/_desktop/") {
        if request.method() == hyper::Method::GET
            && request.uri().path().strip_prefix("/_desktop/") == Some(access.token.as_str())
            && !access.exchanged.swap(true, Ordering::AcqRel)
        {
            let mut response = empty_response(StatusCode::SEE_OTHER);
            response
                .headers_mut()
                .insert(header::LOCATION, "/".parse().unwrap());
            response.headers_mut().insert(
                header::SET_COOKIE,
                format!(
                    "{COOKIE_NAME}={}; Path=/; HttpOnly; SameSite=Strict",
                    access.token
                )
                .parse()
                .expect("hex token is a valid cookie value"),
            );
            response
                .headers_mut()
                .insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
            return Ok(response);
        }
        return Ok(empty_response(StatusCode::FORBIDDEN));
    }
    let authorized = request
        .headers()
        .get_all(header::COOKIE)
        .iter()
        .any(|cookie| {
            cookie.to_str().is_ok_and(|value| {
                value.split(';').any(|part| {
                    part.trim().split_once('=') == Some((COOKIE_NAME, access.token.as_str()))
                })
            })
        });
    if !authorized || request.method() == hyper::Method::CONNECT {
        return Ok(empty_response(StatusCode::FORBIDDEN));
    }
    if request.method() == hyper::Method::GET
        && request.uri().path() == "/api/v1/desktop/screencast/frame"
    {
        return Ok(screencast_frame(request.uri().query()).await);
    }
    if request.method() == hyper::Method::POST
        && request.uri().path() == "/api/v1/desktop/notify"
    {
        return Ok(handle_desktop_notify(request).await);
    }
    request
        .headers_mut()
        .insert(header::USER_AGENT, SERVICE_USER_AGENT.parse().unwrap());
    request.headers_mut().insert(
        header::HOST,
        access
            .service_authority
            .parse()
            .expect("service authority is a valid header value"),
    );
    if request.headers().contains_key(header::ORIGIN) {
        request.headers_mut().insert(
            header::ORIGIN,
            access
                .service_origin
                .parse()
                .expect("service origin is a valid header value"),
        );
    }
    let is_api = request.uri().path().starts_with("/api/");
    Ok(match forward(request).await {
        Ok(response) => response,
        Err(error) => backend_error_response(error, is_api),
    })
}

async fn forward(mut request: Request<Incoming>) -> Result<Response<Body>, BackendError> {
    let client_upgrade = request
        .headers()
        .contains_key(header::UPGRADE)
        .then(|| hyper::upgrade::on(&mut request));
    let socket = tokio::time::timeout(Duration::from_secs(3), connect_service())
        .await
        .map_err(|_| BackendError::Timeout)?
        .map_err(BackendError::Connection)?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(socket))
        .await
        .map_err(BackendError::Http)?;
    tauri::async_runtime::spawn(async move {
        let _ = connection.with_upgrades().await;
    });
    let mut response = sender
        .send_request(request)
        .await
        .map_err(BackendError::Http)?;
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        if let Some(client_upgrade) = client_upgrade {
            let service_upgrade = hyper::upgrade::on(&mut response);
            tauri::async_runtime::spawn(async move {
                if let (Ok(client), Ok(service)) = tokio::join!(client_upgrade, service_upgrade) {
                    let _ = tokio::io::copy_bidirectional(
                        &mut TokioIo::new(client),
                        &mut TokioIo::new(service),
                    )
                    .await;
                }
            });
        }
    }
    Ok(response.map(BodyExt::boxed_unsync))
}

fn backend_error_response(error: BackendError, is_api: bool) -> Response<Body> {
    let status = error.status();
    let message = error.message();
    let (content_type, body) = if is_api {
        (
            "application/json",
            serde_json::json!({ "message": message }).to_string(),
        )
    } else {
        ("text/plain; charset=utf-8", message)
    };
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "no-store")
        .body(
            Full::new(Bytes::from(body))
                .map_err(|error| match error {})
                .boxed_unsync(),
        )
        .expect("desktop error response uses valid headers")
}

async fn handle_desktop_notify(request: Request<Incoming>) -> Response<Body> {
    let Ok(collected) = request.into_body().collect().await else {
        return empty_response(StatusCode::BAD_REQUEST);
    };
    let bytes = collected.to_bytes();
    if bytes.len() > 8192 {
        return empty_response(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return empty_response(StatusCode::BAD_REQUEST);
    };
    let title = value
        .get("title")
        .and_then(|v| v.as_str())
        .unwrap_or("fuckipv6")
        .chars()
        .take(120)
        .collect::<String>();
    let body = value
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .chars()
        .take(400)
        .collect::<String>();
    let urgent = value
        .get("urgent")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    tokio::spawn(async move {
        dispatch_os_notification(&title, &body, urgent).await;
    });
    empty_response(StatusCode::NO_CONTENT)
}

async fn dispatch_os_notification(title: &str, body: &str, urgent: bool) {
    #[cfg(target_os = "linux")]
    {
        let urgency = if urgent { "critical" } else { "normal" };
        let expire_ms = if urgent { "15000" } else { "6000" };
        let _ = tokio::process::Command::new("notify-send")
            .args([
                "-a",
                "fuckipv6",
                "-u",
                urgency,
                "-t",
                expire_ms,
                "--",
                title,
                body,
            ])
            .status()
            .await;
    }
    #[cfg(target_os = "macos")]
    {
        let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let sound = if urgent { " sound name \"Glass\"" } else { "" };
        let script = format!(
            "display notification \"{}\" with title \"{}\"{}",
            esc(body),
            esc(title),
            sound
        );
        let _ = tokio::process::Command::new("osascript")
            .args(["-e", &script])
            .status()
            .await;
    }
    #[cfg(target_os = "windows")]
    {
        let esc = |s: &str| s.replace('\'', "''");
        let script = format!(
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null; \
             $tpl = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); \
             $nodes = $tpl.GetElementsByTagName('text'); \
             $nodes.Item(0).AppendChild($tpl.CreateTextNode('{}')) > $null; \
             $nodes.Item(1).AppendChild($tpl.CreateTextNode('{}')) > $null; \
             $toast = [Windows.UI.Notifications.ToastNotification]::new($tpl); \
             [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('fuckipv6').Show($toast);",
            esc(title),
            esc(body)
        );
        let mut command = tokio::process::Command::new("powershell");
        command.args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &script,
        ]);
        #[cfg(target_os = "windows")]
        command.creation_flags(0x0800_0000);
        command.stdin(std::process::Stdio::null());
        let _ = command.status().await;
        let _ = urgent;
    }
}

fn empty_response(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Empty::new().map_err(|error| match error {}).boxed_unsync());
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}

/// Native screen capture for the desktop shell.
///
/// `getDisplayMedia` in WebKitGTK goes through the ScreenCast portal, which is
/// not available on every compositor. The shell captures the screen itself and
/// streams JPEG frames to the page; the page forwards them as message frames.
async fn screencast_frame(query: Option<&str>) -> Response<Body> {
    let mut scale = 0.5_f64;
    let mut quality = 60_u32;
    if let Some(query) = query {
        for part in query.split('&') {
            if let Some((key, value)) = part.split_once('=') {
                match key {
                    "scale" => {
                        if let Ok(parsed) = value.parse::<f64>() {
                            scale = parsed.clamp(0.2, 1.0);
                        }
                    }
                    "quality" => {
                        if let Ok(parsed) = value.parse::<u32>() {
                            quality = parsed.clamp(20, 90);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    let captured =
        tauri::async_runtime::spawn_blocking(move || capture_screen_jpeg(scale, quality)).await;
    match captured {
        Ok(Ok(bytes)) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "image/jpeg")
            .header(header::CACHE_CONTROL, "no-store")
            .body(
                Full::new(Bytes::from(bytes))
                    .map_err(|error| match error {})
                    .boxed_unsync(),
            )
            .expect("jpeg response uses valid headers"),
        Ok(Err(message)) => Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CACHE_CONTROL, "no-store")
            .body(
                Full::new(Bytes::from(
                    serde_json::json!({ "message": message }).to_string(),
                ))
                .map_err(|error| match error {})
                .boxed_unsync(),
            )
            .expect("error response uses valid headers"),
        Err(_) => empty_response(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

fn capture_screen_jpeg(scale: f64, quality: u32) -> Result<Vec<u8>, String> {
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            let quality = quality.to_string();
            let scale = format!("{scale:.2}");
            if let Some(bytes) = run_capture("grim", &["-t", "jpeg", "-q", &quality, "-s", &scale, "-"]) {
                return Ok(bytes);
            }
        }
        if std::env::var_os("DISPLAY").is_some() {
            let percent = format!("{}%", (scale * 100.0).round().clamp(10.0, 100.0));
            let quality = quality.to_string();
            if let Some(bytes) = run_capture(
                "import",
                &["-window", "root", "-resize", &percent, "-quality", &quality, "jpg:-"],
            ) {
                return Ok(bytes);
            }
        }
        Err("当前桌面环境没有可用的屏幕捕获方式。".into())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (scale, quality);
        Err("当前平台使用系统屏幕捕获。".into())
    }
}

fn run_capture(program: &str, args: &[&str]) -> Option<Vec<u8>> {
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success()
        || output.stdout.len() < 2
        || output.stdout[0] != 0xff
        || output.stdout[1] != 0xd8
    {
        return None;
    }
    Some(output.stdout)
}
