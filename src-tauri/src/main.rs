//! Desktop shell for the browser surface.
//!
//! The node keeps its privileged runtime in `fuckipv6 --webview-shell`; this
//! process only owns the native window and renders the same WebUI bundle the
//! browser uses, with an OS-owned local session instead of a sign-in page.

#[cfg(target_os = "linux")]
mod linux_backend;

#[cfg(not(target_os = "linux"))]
use std::io::{Read, Write};
#[cfg(not(target_os = "linux"))]
use std::net::{IpAddr, SocketAddr, TcpStream};
#[cfg(not(target_os = "linux"))]
use std::path::PathBuf;
#[cfg(not(target_os = "linux"))]
use std::process::{Child, Command, Stdio};
#[cfg(not(target_os = "linux"))]
use std::sync::Mutex;
#[cfg(not(target_os = "linux"))]
use std::thread;
#[cfg(not(target_os = "linux"))]
use std::time::Duration;

use tauri::{WebviewUrl, WebviewWindowBuilder};

const DEFAULT_WEBUI_URL: &str = "http://127.0.0.1:8080/";
#[cfg(not(target_os = "linux"))]
const BACKEND_READY_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(not(target_os = "linux"))]
const BACKEND_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[cfg(not(target_os = "linux"))]
struct ShellBackend(Mutex<Option<Child>>);

#[cfg(not(target_os = "linux"))]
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

#[cfg(not(target_os = "linux"))]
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

#[cfg(not(target_os = "linux"))]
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

#[cfg(not(target_os = "linux"))]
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
    #[cfg(target_os = "linux")]
    let parsed = tauri::async_runtime::block_on(linux_backend::start(port))?;
    let builder = tauri::Builder::default();
    #[cfg(not(target_os = "linux"))]
    let builder = builder.manage(ShellBackend(Mutex::new(start_backend(&host, port)?)));

    builder
        .setup(move |app| {
            let origin = parsed.origin();
            WebviewWindowBuilder::new(app, "main", WebviewUrl::External(parsed.clone()))
                .user_agent("fuckipv6-desktop-shell/1")
                .on_navigation(move |target| target.origin() == origin)
                .title("fuckipv6")
                .inner_size(1440.0, 900.0)
                .min_inner_size(960.0, 640.0)
                .build()?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .map_err(|_| "desktop client unavailable")
}

fn main() {
    if let Err(error) = run() {
        eprintln!("fuckipv6 无法启动：{error}");
        #[cfg(target_os = "linux")]
        if gtk::init().is_ok() {
            use gtk::prelude::*;
            let dialog = gtk::MessageDialog::builder()
                .title("fuckipv6")
                .message_type(gtk::MessageType::Error)
                .buttons(gtk::ButtonsType::Close)
                .text("无法启动桌面客户端")
                .secondary_text(error)
                .build();
            dialog.run();
        }
        std::process::exit(1);
    }
}
