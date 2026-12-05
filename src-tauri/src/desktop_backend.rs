//! Adapt the OS-authenticated service transport to a private WebView origin.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Empty};
use hyper::body::{Bytes, Incoming};
use hyper::header;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
    token: String,
    exchanged: AtomicBool,
}

pub async fn start(port: u16) -> Result<tauri::Url, &'static str> {
    let authority = format!("127.0.0.1:{port}");
    let ready = tokio::time::timeout(Duration::from_secs(3), async {
        let mut socket = connect_service().await?;
        let request = format!("GET / HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
        socket.write_all(request.as_bytes()).await?;
        let mut prefix = [0; 13];
        socket.read_exact(&mut prefix).await?;
        Ok::<_, std::io::Error>(prefix == *b"HTTP/1.1 200 ")
    })
    .await;
    if !matches!(ready, Ok(Ok(true))) {
        #[cfg(target_os = "linux")]
        return Err(
            "桌面系统服务不可用。请检查 fuckipv6.service 是否运行，以及安装时指定的用户和端口。",
        );
        #[cfg(windows)]
        return Err("桌面系统服务不可用。请检查 Windows 服务 fuckipv6 是否运行，以及安装时指定的 SID 和端口。");
        #[cfg(target_os = "macos")]
        return Err("桌面系统服务不可用。请检查 launchd 服务 cc.xlei.fuckipv6 是否运行，以及安装时指定的用户和端口。");
    }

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
    request
        .headers_mut()
        .insert(header::USER_AGENT, SERVICE_USER_AGENT.parse().unwrap());
    Ok(forward(request)
        .await
        .unwrap_or_else(|_| empty_response(StatusCode::BAD_GATEWAY)))
}

async fn forward(
    mut request: Request<Incoming>,
) -> Result<Response<Body>, Box<dyn std::error::Error + Send + Sync>> {
    let client_upgrade = request
        .headers()
        .contains_key(header::UPGRADE)
        .then(|| hyper::upgrade::on(&mut request));
    let socket = connect_service().await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(socket)).await?;
    tauri::async_runtime::spawn(async move {
        let _ = connection.with_upgrades().await;
    });
    let mut response = sender.send_request(request).await?;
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

fn empty_response(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Empty::new().map_err(|error| match error {}).boxed_unsync());
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}
