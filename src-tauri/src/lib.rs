//! Tauri presentation shell embedded into the single `fuckipv6` executable.
//!
//! The shell only adapts the authenticated system-service WebUI into a native
//! window; it does not own a second node runtime or executable entry point.

mod desktop_backend;

use tauri::webview::{PermissionKind, PermissionResponse};
use tauri::{WebviewUrl, WebviewWindowBuilder};

const DEFAULT_WEBUI_URL: &str = "http://127.0.0.1:41868/";

fn run_inner() -> Result<(), String> {
    let url = std::env::var("FUCKIPV6_WEBUI_URL").unwrap_or_else(|_| DEFAULT_WEBUI_URL.to_string());
    let parsed = url
        .parse::<tauri::Url>()
        .map_err(|_| "桌面客户端地址无效。")?;
    let host = parsed.host_str().unwrap_or("localhost").to_string();
    if parsed.scheme() != "http" || host != "127.0.0.1" || parsed.path() != "/" {
        return Err("桌面客户端地址应为使用 HTTP 的本机地址。".into());
    }
    let port = parsed
        .port_or_known_default()
        .ok_or("桌面客户端地址缺少端口。")?;
    let parsed = tauri::async_runtime::block_on(desktop_backend::start(port))?;
    tauri::Builder::default()
        .setup(move |app| {
            let origin = parsed.origin();
            WebviewWindowBuilder::new(app, "main", WebviewUrl::External(parsed.clone()))
                .user_agent("fuckipv6-desktop-shell/1")
                .on_navigation(move |target| target.origin() == origin)
                .on_permission_request(|_, kind| match kind {
                    PermissionKind::Microphone
                    | PermissionKind::Camera
                    | PermissionKind::DisplayCapture => PermissionResponse::Allow,
                    _ => PermissionResponse::Default,
                })
                .title("fuckipv6")
                .inner_size(1440.0, 900.0)
                .min_inner_size(960.0, 640.0)
                .build()?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .map_err(|error| format!("无法打开桌面窗口（{error}）。"))
}

/// Open the native Tauri presentation in the current desktop session.
pub fn run() {
    if let Err(error) = run_inner() {
        eprintln!("fuckipv6 无法启动：{error}");
        #[cfg(target_os = "linux")]
        if gtk::init().is_ok() {
            use gtk::prelude::*;
            let dialog = gtk::MessageDialog::builder()
                .title("fuckipv6")
                .message_type(gtk::MessageType::Error)
                .buttons(gtk::ButtonsType::Close)
                .text("无法启动桌面客户端")
                .secondary_text(&error)
                .build();
            dialog.run();
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR};
            let message: Vec<u16> = error.encode_utf16().chain([0]).collect();
            let title: Vec<u16> = "fuckipv6".encode_utf16().chain([0]).collect();
            // SAFETY: both UTF-16 strings remain valid for the dialog call.
            unsafe {
                MessageBoxW(
                    std::ptr::null_mut(),
                    message.as_ptr(),
                    title.as_ptr(),
                    MB_ICONERROR,
                )
            };
        }
        #[cfg(target_os = "macos")]
        let _ = std::process::Command::new("/usr/bin/osascript")
            .args([
                "-e",
                "on run argv",
                "-e",
                r#"display alert "fuckipv6" message (item 1 of argv) as critical"#,
                "-e",
                "end run",
                &error,
            ])
            .status();
        std::process::exit(1);
    }
}
