use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fmt;
#[cfg(target_os = "linux")]
use std::path::Path;

/// The control surface selected for this node process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiMode {
    /// Browser-hosted control panel. On desktop systems the Tauri application is
    /// the preferred packaged client; this mode remains available to CLI users.
    WebUi,
    /// Loopback WebUI endpoint consumed by the separately launched Tauri shell.
    WebViewShell,
    /// WebUI hosted by a node without a local desktop session.
    Headless,
}

impl UiMode {
    pub fn is_headless(self) -> bool {
        matches!(self, Self::Headless)
    }

    pub fn is_web_ui(self) -> bool {
        matches!(self, Self::WebUi | Self::WebViewShell)
    }

    pub fn is_webview_shell(self) -> bool {
        matches!(self, Self::WebViewShell)
    }

    /// Whether this mode is intended to be paired with a native desktop shell.
    pub fn is_desktop_surface(self) -> bool {
        matches!(self, Self::WebViewShell)
    }

    /// Compatibility name retained for existing adapters.
    pub fn is_gui(self) -> bool {
        self.is_desktop_surface()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiModeRequest {
    Auto,
    WebUi,
    /// Explicit loopback WebUI request for the Tauri shell.
    WebViewShell,
    Headless,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplayEnvironment {
    LinuxX11,
    LinuxWayland,
    WindowsDesktop,
    MacosDesktop,
    Headless,
}

impl DisplayEnvironment {
    pub fn has_desktop(self) -> bool {
        !matches!(self, Self::Headless)
    }

    fn detect_with(mut get_var: impl FnMut(&str) -> Option<String>) -> Self {
        #[cfg(target_os = "linux")]
        {
            if get_var("WAYLAND_DISPLAY")
                .map(|value| !value.trim().is_empty())
                .unwrap_or(false)
            {
                return Self::LinuxWayland;
            }
            if get_var("DISPLAY")
                .map(|value| !value.trim().is_empty())
                .unwrap_or(false)
            {
                return Self::LinuxX11;
            }
            let session_type = get_var("XDG_SESSION_TYPE")
                .map(|value| value.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if session_type == "wayland" {
                return Self::LinuxWayland;
            }
            if session_type == "x11" {
                return Self::LinuxX11;
            }
            if ["XDG_CURRENT_DESKTOP", "DESKTOP_SESSION"]
                .iter()
                .any(|key| {
                    get_var(key)
                        .map(|value| !value.trim().is_empty())
                        .unwrap_or(false)
                })
            {
                return Self::LinuxX11;
            }
            Self::Headless
        }

        #[cfg(windows)]
        {
            if get_var("SESSIONNAME")
                .map(|value| {
                    let value = value.trim();
                    !value.is_empty() && !value.eq_ignore_ascii_case("services")
                })
                .unwrap_or(false)
            {
                Self::WindowsDesktop
            } else {
                Self::Headless
            }
        }

        #[cfg(target_os = "macos")]
        {
            Self::MacosDesktop
        }

        #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
        {
            Self::Headless
        }
    }

    pub fn detect() -> Self {
        let environment = Self::detect_with(|key| std::env::var(key).ok());
        if environment.has_desktop() {
            return environment;
        }

        // A system service starts outside the graphical user's environment, so
        // display variables can be absent while a desktop session is active.
        #[cfg(target_os = "linux")]
        if let Some(desktop) =
            detect_linux_desktop_sockets(Path::new("/run/user"), Path::new("/tmp/.X11-unix"))
        {
            return desktop;
        }

        environment
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_desktop_sockets(
    runtime_root: &Path,
    x11_socket_root: &Path,
) -> Option<DisplayEnvironment> {
    use std::os::unix::fs::FileTypeExt;

    if let Ok(entries) = std::fs::read_dir(runtime_root) {
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_dir() {
                continue;
            }
            let Ok(session_entries) = std::fs::read_dir(entry.path()) else {
                continue;
            };
            if session_entries.flatten().any(|candidate| {
                candidate
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with("wayland-") && !name.ends_with(".lock"))
                    && candidate
                        .file_type()
                        .map(|kind| kind.is_socket())
                        .unwrap_or(false)
            }) {
                return Some(DisplayEnvironment::LinuxWayland);
            }
        }
    }

    std::fs::read_dir(x11_socket_root)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .any(|candidate| {
            candidate
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with('X') && name.len() > 1)
                && candidate
                    .file_type()
                    .map(|kind| kind.is_socket())
                    .unwrap_or(false)
        })
        .then_some(DisplayEnvironment::LinuxX11)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UiCapabilities {
    pub display: DisplayEnvironment,
}

impl UiCapabilities {
    pub fn detect() -> Self {
        Self {
            display: DisplayEnvironment::detect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct UiModeResolution {
    pub requested: UiModeRequest,
    pub effective: UiMode,
    pub display: DisplayEnvironment,
    /// Retained for v1 wire compatibility. The retired GPUI renderer is never
    /// available, so new responses always set this legacy capability to false.
    pub gpui_available: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiModeError {
    ConflictingFlags,
    HeadlessRequiresNoDesktop,
}

impl fmt::Display for UiModeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConflictingFlags => formatter.write_str("UI mode flags are mutually exclusive"),
            Self::HeadlessRequiresNoDesktop => formatter
                .write_str("headless node control is only available without a desktop session"),
        }
    }
}

impl std::error::Error for UiModeError {}

pub fn request_from_legacy_flags(
    cli_headless: bool,
    cli_gui: bool,
) -> Result<UiModeRequest, UiModeError> {
    match (cli_headless, cli_gui) {
        (true, true) => Err(UiModeError::ConflictingFlags),
        (true, false) => Ok(UiModeRequest::Headless),
        (false, true) => Ok(UiModeRequest::WebUi),
        (false, false) => Ok(UiModeRequest::Auto),
    }
}

pub fn resolve_ui_mode(
    requested: UiModeRequest,
    capabilities: UiCapabilities,
) -> Result<UiModeResolution, UiModeError> {
    if requested == UiModeRequest::Headless && capabilities.display.has_desktop() {
        return Err(UiModeError::HeadlessRequiresNoDesktop);
    }

    let effective = match requested {
        UiModeRequest::Auto if capabilities.display.has_desktop() => UiMode::WebUi,
        UiModeRequest::Auto => UiMode::Headless,
        UiModeRequest::WebUi => UiMode::WebUi,
        UiModeRequest::WebViewShell => UiMode::WebViewShell,
        UiModeRequest::Headless => UiMode::Headless,
    };

    Ok(UiModeResolution {
        requested,
        effective,
        display: capabilities.display,
        gpui_available: false,
    })
}

pub fn resolve_legacy_ui_mode(
    cli_headless: bool,
    cli_gui: bool,
) -> Result<UiModeResolution, UiModeError> {
    let requested = apply_environment_request(request_from_legacy_flags(cli_headless, cli_gui)?)?;
    resolve_ui_mode(requested, UiCapabilities::detect())
}

/// Apply process-level compatibility overrides without changing the detected
/// display environment.
pub fn apply_environment_request(requested: UiModeRequest) -> Result<UiModeRequest, UiModeError> {
    if requested != UiModeRequest::Auto {
        if environment_enabled("FUCKIPV6_HEADLESS") || environment_enabled("FUCKIPV6_GUI") {
            return Err(UiModeError::ConflictingFlags);
        }
        return Ok(requested);
    }

    let headless = environment_enabled("FUCKIPV6_HEADLESS");
    let webui = environment_enabled("FUCKIPV6_GUI");
    match (headless, webui) {
        (true, true) => Err(UiModeError::ConflictingFlags),
        (true, false) => Ok(UiModeRequest::Headless),
        (false, true) => Ok(UiModeRequest::WebUi),
        (false, false) => Ok(UiModeRequest::Auto),
    }
}

pub fn resolve_ui_request(
    requested: UiModeRequest,
    capabilities: UiCapabilities,
) -> Result<UiModeResolution, UiModeError> {
    resolve_ui_mode(apply_environment_request(requested)?, capabilities)
}

fn environment_enabled(key: &str) -> bool {
    std::env::var(key)
        .map(|value| {
            let value = value.trim();
            !value.is_empty() && value != "0" && !value.eq_ignore_ascii_case("false")
        })
        .unwrap_or(false)
}

pub fn detect_ui_mode(cli_headless: bool, cli_gui: bool) -> UiMode {
    resolve_legacy_ui_mode(cli_headless, cli_gui)
        .map(|resolution| resolution.effective)
        .unwrap_or(UiMode::Headless)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_auto_uses_webui_and_headless_auto_uses_headless_surface() {
        for display in [
            DisplayEnvironment::LinuxX11,
            DisplayEnvironment::LinuxWayland,
            DisplayEnvironment::WindowsDesktop,
            DisplayEnvironment::MacosDesktop,
        ] {
            assert_eq!(
                resolve_ui_mode(UiModeRequest::Auto, UiCapabilities { display })
                    .expect("desktop mode")
                    .effective,
                UiMode::WebUi
            );
        }

        assert_eq!(
            resolve_ui_mode(
                UiModeRequest::Auto,
                UiCapabilities {
                    display: DisplayEnvironment::Headless,
                },
            )
            .expect("headless mode")
            .effective,
            UiMode::Headless
        );
    }

    #[test]
    fn webui_is_available_on_desktop_and_headless_hosts() {
        for display in [
            DisplayEnvironment::LinuxWayland,
            DisplayEnvironment::Headless,
        ] {
            assert_eq!(
                resolve_ui_mode(UiModeRequest::WebUi, UiCapabilities { display })
                    .expect("WebUI mode")
                    .effective,
                UiMode::WebUi
            );
        }
    }

    #[test]
    fn explicit_headless_mode_is_rejected_on_a_desktop_host() {
        assert_eq!(
            resolve_ui_mode(
                UiModeRequest::Headless,
                UiCapabilities {
                    display: DisplayEnvironment::LinuxX11,
                },
            ),
            Err(UiModeError::HeadlessRequiresNoDesktop)
        );
    }

    #[test]
    fn mode_status_uses_stable_wire_values_without_native_ui_capabilities() {
        let resolution = resolve_ui_mode(
            UiModeRequest::WebUi,
            UiCapabilities {
                display: DisplayEnvironment::Headless,
            },
        )
        .expect("WebUI mode should resolve");
        let encoded = serde_json::to_value(resolution).expect("serialize UI mode status");
        assert_eq!(encoded["requested"], "web_ui");
        assert_eq!(encoded["effective"], "web_ui");
        assert_eq!(encoded["display"], "headless");
        assert_eq!(encoded["gpui_available"], false);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_display_detection_distinguishes_wayland_x11_and_headless() {
        let wayland = DisplayEnvironment::detect_with(|key| match key {
            "WAYLAND_DISPLAY" => Some("wayland-0".into()),
            "DISPLAY" => Some(":0".into()),
            _ => None,
        });
        assert_eq!(wayland, DisplayEnvironment::LinuxWayland);

        let x11 = DisplayEnvironment::detect_with(|key| match key {
            "DISPLAY" => Some(":0".into()),
            _ => None,
        });
        assert_eq!(x11, DisplayEnvironment::LinuxX11);

        assert_eq!(
            DisplayEnvironment::detect_with(|_| None),
            DisplayEnvironment::Headless
        );
        assert_eq!(
            DisplayEnvironment::detect_with(|key| match key {
                "XDG_CURRENT_DESKTOP" => Some("niri".into()),
                "XDG_SESSION_TYPE" => Some("wayland".into()),
                _ => None,
            }),
            DisplayEnvironment::LinuxWayland
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_session_socket_detection_handles_headless_service_environment() {
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        fn temporary_directory(label: &str) -> std::path::PathBuf {
            let path = std::env::temp_dir().join(format!(
                "fuckipv6-ui-mode-{label}-{}-{}",
                std::process::id(),
                NEXT_ID.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).expect("temporary UI mode directory");
            path
        }

        let runtime_root = temporary_directory("wayland-run");
        let wayland_session = runtime_root.join("1000");
        std::fs::create_dir_all(&wayland_session).expect("Wayland session directory");
        let wayland_socket =
            UnixListener::bind(wayland_session.join("wayland-1")).expect("Wayland session socket");
        let empty_x11 = temporary_directory("empty-x11");
        assert_eq!(
            detect_linux_desktop_sockets(&runtime_root, &empty_x11),
            Some(DisplayEnvironment::LinuxWayland)
        );
        drop(wayland_socket);
        let _ = std::fs::remove_dir_all(runtime_root);

        let empty_runtime = temporary_directory("empty-run");
        let x11_root = temporary_directory("x11");
        let x11_socket = UnixListener::bind(x11_root.join("X0")).expect("X11 session socket");
        assert_eq!(
            detect_linux_desktop_sockets(&empty_runtime, &x11_root),
            Some(DisplayEnvironment::LinuxX11)
        );
        drop(x11_socket);
        let _ = std::fs::remove_dir_all(empty_runtime);
        let _ = std::fs::remove_dir_all(empty_x11);
        let _ = std::fs::remove_dir_all(x11_root);
    }

    #[cfg(windows)]
    #[test]
    fn windows_service_session_detection_is_headless() {
        assert_eq!(
            DisplayEnvironment::detect_with(|key| {
                (key == "SESSIONNAME").then(|| "Services".into())
            }),
            DisplayEnvironment::Headless
        );
        assert_eq!(
            DisplayEnvironment::detect_with(|key| {
                (key == "SESSIONNAME").then(|| "Console".into())
            }),
            DisplayEnvironment::WindowsDesktop
        );
    }
}
