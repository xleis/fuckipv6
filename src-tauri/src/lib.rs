//! Tauri presentation shell embedded into the single `fuckipv6` executable.
//!
//! The shell only adapts the authenticated system-service WebUI into a native
//! window; it does not own a second node runtime or executable entry point.

mod desktop_backend;

use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::webview::{PermissionKind, PermissionResponse};
use tauri::{Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent};

const DEFAULT_WEBUI_URL: &str = "http://127.0.0.1:41868/";
const TRAY_ICON_PNG: &[u8] = include_bytes!("../icons/icon.png");

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn hide_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.hide();
    }
}

fn toggle_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let visible = window.is_visible().unwrap_or(false);
        let minimized = window.is_minimized().unwrap_or(false);
        if visible && !minimized {
            let _ = window.hide();
        } else {
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();
        }
    }
}

fn setup_system_tray(app: &tauri::App) -> Result<bool, Box<dyn std::error::Error>> {
    let show_item = MenuItem::with_id(app, "tray_show", "显示主窗口", true, None::<&str>)?;
    let hide_item = MenuItem::with_id(app, "tray_hide", "隐藏到托盘", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "tray_quit", "退出 fuckipv6", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_item, &hide_item, &sep, &quit_item])?;

    let mut builder = TrayIconBuilder::with_id("main-tray")
        .tooltip("fuckipv6")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "tray_show" => show_main_window(app),
            "tray_hide" => hide_main_window(app),
            "tray_quit" => {
                desktop_backend::shutdown_embedded_service();
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                toggle_main_window(tray.app_handle());
            }
        });

    if let Ok(icon) = Image::from_bytes(TRAY_ICON_PNG) {
        builder = builder.icon(icon);
    } else if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    builder.build(app)?;
    Ok(true)
}

fn percent_encode_html(html: &str) -> String {
    use std::fmt::Write;
    let mut encoded = String::with_capacity(html.len() * 3);
    for byte in html.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char);
            }
            _ => {
                let _ = write!(&mut encoded, "%{byte:02X}");
            }
        }
    }
    encoded
}

fn data_page_url(html: &str) -> Result<tauri::Url, String> {
    tauri::Url::parse(&format!(
        "data:text/html;charset=utf-8,{}",
        percent_encode_html(html)
    ))
    .map_err(|error| format!("启动页面地址无效（{error}）。"))
}

fn loading_page_url() -> Result<tauri::Url, String> {
    data_page_url(
        r#"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>fuckipv6</title>
<style>html,body{height:100%;margin:0}body{display:flex;align-items:center;justify-content:center;background:#0f1115;color:#e6e8ee;font:14px/1.6 "Segoe UI","Microsoft YaHei",system-ui,sans-serif}.box{display:flex;flex-direction:column;align-items:center;gap:14px}.spinner{width:28px;height:28px;border:3px solid rgba(255,255,255,.18);border-top-color:#6ea8ff;border-radius:50%;animation:spin .8s linear infinite}@keyframes spin{to{transform:rotate(360deg)}}.title{font-size:15px;font-weight:600}.hint{color:#8b93a7;font-size:12px}</style></head>
<body><div class="box"><div class="spinner"></div><div class="title">正在启动 fuckipv6…</div><div class="hint">正在准备本地网络与界面，请稍候</div></div></body></html>"#,
    )
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn error_page_url(error: &str) -> Result<tauri::Url, String> {
    let html = format!(
        r#"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>fuckipv6</title>
<style>body{{margin:0;display:flex;align-items:center;justify-content:center;height:100vh;background:#0f1115;color:#e6e8ee;font:14px/1.6 "Segoe UI","Microsoft YaHei",system-ui,sans-serif}}.box{{max-width:760px;padding:24px}}h1{{font-size:16px}}pre{{white-space:pre-wrap;word-break:break-word;background:#171a21;border:1px solid #2a2f3a;border-radius:8px;padding:12px;color:#f0b4b4}}</style></head>
<body><div class="box"><h1>无法启动 fuckipv6</h1><pre>{}</pre><p>可关闭托盘中的 fuckipv6 后重试。</p></div></body></html>"#,
        html_escape(error)
    );
    data_page_url(&html)
}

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
    let origin = parsed.origin();
    let app = tauri::Builder::default()
        .setup(move |app| {
            let tray_ready = match setup_system_tray(app) {
                Ok(ready) => ready,
                Err(error) => {
                    eprintln!("fuckipv6 系统托盘初始化失败，将回退为普通窗口模式：{error}");
                    false
                }
            };
            // 先显示窗口与启动页，后台服务启动完成后再导航到 WebUI，避免等待
            // control/node/TUN/DNS 初始化期间窗口迟迟不出现。
            let loading = loading_page_url()?;
            let window = WebviewWindowBuilder::new(app, "main", WebviewUrl::External(loading))
                .user_agent("fuckipv6-desktop-shell/1")
                .on_navigation(move |target| target.origin() == origin || target.scheme() == "data")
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
            if tray_ready {
                let win_handle = window.clone();
                window.on_window_event(move |event| {
                    if let WindowEvent::CloseRequested { api, .. } = event {
                        api.prevent_close();
                        let _ = win_handle.hide();
                    }
                });
            }
            let backend_window = window.clone();
            tauri::async_runtime::spawn(async move {
                match desktop_backend::start(port).await {
                    Ok(url) => {
                        if let Err(error) = backend_window.navigate(url) {
                            eprintln!("fuckipv6 无法打开 WebUI：{error}");
                        }
                    }
                    Err(error) => {
                        eprintln!("fuckipv6 无法启动：{error}");
                        if let Ok(page) = error_page_url(&error) {
                            let _ = backend_window.navigate(page);
                        }
                    }
                }
            });
            Ok(())
        })
        .build(tauri::generate_context!())
        .map_err(|error| format!("无法打开桌面窗口（{error}）。"))?;
    app.run(|_, event| {
        if let tauri::RunEvent::Exit = event {
            desktop_backend::shutdown_embedded_service();
        }
    });
    Ok(())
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
