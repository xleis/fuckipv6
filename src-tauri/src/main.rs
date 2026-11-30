//! Desktop shell for the browser surface.
//!
//! The node keeps its privileged runtime in `fuckipv6 --webview-shell`; this
//! process only owns the native window and renders the same WebUI bundle the
//! browser uses. Because WebKitGTK cannot run the owner's WebAuthn ceremony,
//! the shell redeems the single-use bootstrap token the node writes into its
//! runtime directory and keeps the resulting owner session cookie in this
//! webview only.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use tauri::webview::cookie::Cookie;
use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};

const DEFAULT_RUNTIME_DIR: &str = "/run/fuckipv6";
const LEGACY_RUNTIME_DIR: &str = "/run/fuckipv6-gpui-root";
const TOKEN_FILE: &str = "webview-shell.token";
const DEFAULT_WEBUI_URL: &str = "http://127.0.0.1:8080/";
const BACKEND_READY_TIMEOUT: Duration = Duration::from_secs(15);
const BACKEND_POLL_INTERVAL: Duration = Duration::from_millis(100);

struct ShellBackend(Mutex<Option<Child>>);

impl Drop for ShellBackend {
    fn drop(&mut self) {
        let Ok(mut backend) = self.0.lock() else {
            return;
        };
        let Some(mut child) = backend.take() else {
            return;
        };
        if child.try_wait().ok().flatten().is_none() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn backend_binary() -> Result<PathBuf, &'static str> {
    let executable_name = if cfg!(windows) {
        "fuckipv6.exe"
    } else {
        "fuckipv6"
    };

    if let Some(path) = std::env::var_os("FUCKIPV6_NODE_BINARY") {
        let path = PathBuf::from(path);
        return path
            .is_file()
            .then_some(path)
            .ok_or("client service unavailable");
    }

    let mut candidates = Vec::new();
    if let Ok(executable) = std::env::current_exe() {
        if let Some(directory) = executable.parent() {
            candidates.push(directory.join(executable_name));
        }
    }
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    if let Some(target_directory) = std::env::var_os("CARGO_TARGET_DIR") {
        candidates.push(
            PathBuf::from(target_directory)
                .join(profile)
                .join(executable_name),
        );
    }
    let manifest_directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    candidates.push(
        manifest_directory
            .join("../target")
            .join(profile)
            .join(executable_name),
    );
    candidates.push(
        manifest_directory
            .join("target")
            .join(profile)
            .join(executable_name),
    );

    candidates
        .into_iter()
        .find(|path| path.is_file())
        .ok_or("client service unavailable")
}

fn webui_is_ready(host: &str, port: u16) -> bool {
    let address = format!("{host}:{port}");
    let Ok(ip) = host.parse::<IpAddr>() else {
        return false;
    };
    let socket_address = SocketAddr::new(ip, port);
    let Ok(mut stream) = TcpStream::connect_timeout(&socket_address, Duration::from_millis(200))
    else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let request = format!(
        "GET /api/v1/auth/session HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut response = String::new();
    if stream.read_to_string(&mut response).is_err() {
        return false;
    }
    response
        .lines()
        .next()
        .is_some_and(|status| status.starts_with("HTTP/1.") && status.contains(" 200 "))
}

fn start_backend(host: &str, port: u16) -> Result<Option<Child>, &'static str> {
    if webui_is_ready(host, port) {
        return Ok(None);
    }

    let binary = backend_binary()?;
    let mut child = Command::new(binary)
        .args(["--webview-shell", "--webui-port", &port.to_string()])
        .env("FUCKIPV6_WEBUI_BIND", "127.0.0.1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "client service unavailable")?;

    let deadline = std::time::Instant::now() + BACKEND_READY_TIMEOUT;
    while std::time::Instant::now() < deadline {
        if webui_is_ready(host, port) {
            return Ok(Some(child));
        }
        if child.try_wait().ok().flatten().is_some() {
            return Err("client service unavailable");
        }
        thread::sleep(BACKEND_POLL_INTERVAL);
    }

    let _ = child.kill();
    let _ = child.wait();
    Err("client service unavailable")
}

fn token_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR") {
        if !dir.trim().is_empty() {
            candidates.push(PathBuf::from(dir).join(TOKEN_FILE));
        }
    }
    if let Ok(dir) = std::env::var("FUCKIPV6_RUNTIME_DIR") {
        if !dir.trim().is_empty() {
            candidates.push(PathBuf::from(dir).join(TOKEN_FILE));
        }
    }
    candidates.push(PathBuf::from(DEFAULT_RUNTIME_DIR).join(TOKEN_FILE));
    candidates.push(PathBuf::from(LEGACY_RUNTIME_DIR).join(TOKEN_FILE));
    candidates
}

fn read_shell_tokens() -> Vec<String> {
    let mut tokens = Vec::new();
    for path in token_candidates() {
        if let Ok(token) = std::fs::read_to_string(&path) {
            let token = token.trim().to_string();
            if !token.is_empty() && !tokens.contains(&token) {
                tokens.push(token);
            }
        }
    }
    tokens
}

/// Minimal HTTP/1.1 POST: the shell only ever talks to the loopback node, so a
/// full HTTP client would add a dependency without adding capability.
fn redeem_session(host: &str, port: u16, token: &str) -> Result<String, String> {
    let address = format!("{host}:{port}");
    let mut stream = TcpStream::connect(&address).map_err(|error| error.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|error| error.to_string())?;
    let body = format!("{{\"token\":\"{token}\"}}");
    let request = format!(
        "POST /api/auth/local-session HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| error.to_string())?;
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|error| error.to_string())?;
    let status = response.lines().next().unwrap_or_default().to_string();
    if !status.contains(" 200 ") {
        return Err(status);
    }
    for line in response.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(value) = lower.strip_prefix("set-cookie:") {
            let offset = line.len() - value.len();
            return Ok(line[offset..].trim().to_string());
        }
    }
    Err("missing Set-Cookie in local-session response".to_string())
}

fn run() -> Result<(), &'static str> {
    let url = std::env::var("FUCKIPV6_WEBUI_URL").unwrap_or_else(|_| DEFAULT_WEBUI_URL.to_string());
    let parsed = url
        .parse::<tauri::Url>()
        .map_err(|_| "client service unavailable")?;
    let host = parsed.host_str().unwrap_or("localhost").to_string();
    if parsed.scheme() != "http" || host != "127.0.0.1" || parsed.path() != "/" {
        return Err("client service unavailable");
    }
    let port = parsed
        .port_or_known_default()
        .ok_or("client service unavailable")?;
    let backend = start_backend(&host, port)?;
    let origin = format!("{scheme}://{host}:{port}/", scheme = parsed.scheme());

    tauri::Builder::default()
        .manage(ShellBackend(Mutex::new(backend)))
        .setup(move |app| {
            let window =
                WebviewWindowBuilder::new(app, "main", WebviewUrl::External(parsed.clone()))
                    .title("fuckipv6")
                    .inner_size(1440.0, 900.0)
                    .min_inner_size(960.0, 640.0)
                    .build()?;

            let tokens = read_shell_tokens();
            if tokens.is_empty() {
                eprintln!(
                    "[shell] no bootstrap token in {:?}; the owner gate will ask for a password",
                    token_candidates()
                );
            } else {
                // Stale tokens from earlier runs may still sit in another
                // runtime directory: try each until the node accepts one.
                for token in &tokens {
                    match redeem_session(&host, port, token) {
                        Ok(set_cookie) => match Cookie::parse(set_cookie) {
                            Ok(mut cookie) => {
                                cookie.set_domain(host.clone());
                                match window.set_cookie(cookie) {
                                    Ok(()) => {
                                        eprintln!("[shell] local owner session established");
                                        break;
                                    }
                                    Err(error) => {
                                        eprintln!(
                                            "[shell] could not install owner session: {error}"
                                        )
                                    }
                                }
                            }
                            Err(error) => eprintln!("[shell] unparsable session cookie: {error}"),
                        },
                        Err(error) => eprintln!("[shell] token rejected: {error}"),
                    }
                }
            }

            window.navigate(origin.parse()?)?;
            window.set_focus()?;
            app.manage(());
            Ok(())
        })
        .run(tauri::generate_context!())
        .map_err(|_| "desktop client unavailable")
}

fn main() {
    if run().is_err() {
        eprintln!("fuckipv6 无法启动，请检查安装后重试。");
        std::process::exit(1);
    }
}
