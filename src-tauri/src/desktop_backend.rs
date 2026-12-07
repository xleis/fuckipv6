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
    token: String,
    exchanged: AtomicBool,
}

#[derive(Debug)]
enum BackendError {
    Connection(io::Error),
    Http(hyper::Error),
    Status(StatusCode),
    Timeout,
}

impl BackendError {
    fn status(&self) -> StatusCode {
        match self {
            Self::Connection(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                StatusCode::FORBIDDEN
            }
            Self::Connection(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Timeout => StatusCode::GATEWAY_TIMEOUT,
            Self::Http(_) | Self::Status(_) => StatusCode::BAD_GATEWAY,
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
        }
    }
}

async fn probe_service<Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    authority: &str,
    connect: impl Future<Output = io::Result<Stream>>,
    deadline: Duration,
) -> Result<(), BackendError> {
    tokio::time::timeout(deadline, async {
        let stream = connect.await.map_err(BackendError::Connection)?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(BackendError::Http)?;
        let task = tokio::spawn(connection);
        let request = Request::builder()
            .uri("/")
            .header(header::HOST, authority)
            .header(header::CONNECTION, "close")
            .header(header::USER_AGENT, SERVICE_USER_AGENT)
            .body(Empty::<Bytes>::new())
            .expect("loopback authority is a valid header value");
        let response = sender.send_request(request).await;
        task.abort();
        let status = response.map_err(BackendError::Http)?.status();
        if status == StatusCode::OK {
            Ok(())
        } else {
            Err(BackendError::Status(status))
        }
    })
    .await
    .map_err(|_| BackendError::Timeout)?
}

pub async fn start(port: u16) -> Result<tauri::Url, String> {
    let authority = format!("127.0.0.1:{port}");
    probe_service(&authority, connect_service(), Duration::from_secs(3))
        .await
        .map_err(|error| error.message())?;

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

fn empty_response(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Empty::new().map_err(|error| match error {}).boxed_unsync());
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};

    #[tokio::test]
    async fn readiness_reports_service_status_and_response_errors() {
        async fn probe(response: &'static [u8]) -> Result<(), BackendError> {
            let (client, mut server) = duplex(1024);
            tokio::spawn(async move {
                let mut request = [0; 1024];
                server.read(&mut request).await.unwrap();
                server.write_all(response).await.unwrap();
            });
            probe_service(
                "127.0.0.1:41868",
                async { Ok(client) },
                Duration::from_secs(2),
            )
            .await
        }
        assert!(probe(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .is_ok());
        assert!(matches!(
            probe(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n").await,
            Err(BackendError::Status(StatusCode::SERVICE_UNAVAILABLE))
        ));
        assert!(matches!(
            probe(b"bad response\r\n\r\n").await,
            Err(BackendError::Http(_))
        ));
    }

    #[tokio::test]
    async fn readiness_keeps_connection_errors_and_proxy_timeout_visible() {
        for (kind, status) in [
            (io::ErrorKind::NotFound, StatusCode::SERVICE_UNAVAILABLE),
            (io::ErrorKind::PermissionDenied, StatusCode::FORBIDDEN),
        ] {
            let failure = probe_service(
                "127.0.0.1:41868",
                async { Err::<DuplexStream, _>(kind.into()) },
                Duration::from_secs(1),
            )
            .await
            .unwrap_err();
            assert!(matches!(&failure, BackendError::Connection(error) if error.kind() == kind));
            let response = backend_error_response(failure, true);
            assert_eq!(response.status(), status);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap()["message"].is_string()
            );
        }
        let failure = probe_service(
            "127.0.0.1:41868",
            std::future::pending::<io::Result<DuplexStream>>(),
            Duration::from_millis(5),
        )
        .await
        .unwrap_err();
        assert!(matches!(failure, BackendError::Timeout));
        assert_eq!(
            backend_error_response(failure, false).status(),
            StatusCode::GATEWAY_TIMEOUT
        );
    }
}
