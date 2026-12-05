pub mod mode;
mod surface;

pub(crate) use surface::{acquire as acquire_surface, SurfaceLease, UiSurfaceKind};

pub use mode::{
    apply_environment_request, detect_ui_mode, resolve_legacy_ui_mode, resolve_ui_mode,
    resolve_ui_request, DisplayEnvironment, UiCapabilities, UiMode, UiModeError, UiModeRequest,
    UiModeResolution,
};

/// WebUI 无头控制服务入口。它只报告服务地址，不打开浏览器或第二套桌面 UI。
/// 桌面版由独立 Tauri 外壳显示；此入口只启动 WebUI 服务。
/// Bootstrap hook for the desktop web-view shell (Tauri). The node and its
/// browser surface are already serving on loopback; the shell process owns the
/// native window, so this process only reports the local endpoint. Servers are
/// bound to 127.0.0.1 by the WebUI adapter, never to a LAN address.
pub async fn run_webview_shell_bootstrap(webui_port: u16) -> anyhow::Result<()> {
    let url = format!("http://127.0.0.1:{webui_port}");
    println!("========================================================================");
    println!("🪟 fuckipv6 WebView 桌面外壳后端已启动");
    println!("------------------------------------------------------------------------");
    println!("外壳地址: {url}");
    println!("说明: 该模式只服务本机 WebView 窗口，不打开浏览器。");
    println!("========================================================================");
    tracing::info!("🪟 WebView 外壳后端就绪（仅回环地址）: {url}");
    Ok(())
}

pub async fn run_webui_window(webui_port: u16) -> anyhow::Result<()> {
    let url = format!("http://127.0.0.1:{webui_port}");

    println!("========================================================================");
    println!("🚀 fuckipv6 WebUI 控制服务已启动");
    println!("------------------------------------------------------------------------");
    println!("控制台地址: {url}");
    println!("不会自动打开浏览器；可从其他设备访问上述地址。");
    println!("========================================================================");

    tracing::info!("🖥️ WebUI 仅提供服务，不启动桌面窗口: {url}");
    Ok(())
}
