use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fmt;
#[cfg(target_os = "linux")]
use std::path::Path;

/// The control surface selected for this node process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiMode {
    /// Browser-hosted control panel.
    #[serde(alias = "headless")]
    WebUi,
    /// Desktop window backed by the loopback control panel.
    #[serde(alias = "gpui")]
    WebViewShell,
}

impl UiMode {
    pub fn for_display(display: DisplayEnvironment) -> Self {
        if display.has_desktop() {
            Self::WebViewShell
        } else {
            Self::WebUi
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiModeRequest {
    Auto,
    WebUi,
    /// Explicit loopback WebUI request for the Tauri shell.
    #[serde(alias = "gpui")]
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

pub fn resolve_ui_mode(
    requested: UiModeRequest,
    capabilities: UiCapabilities,
) -> Result<UiModeResolution, UiModeError> {
    if requested == UiModeRequest::Headless && capabilities.display.has_desktop() {
        return Err(UiModeError::HeadlessRequiresNoDesktop);
    }

    let effective = match requested {
        UiModeRequest::Auto => UiMode::for_display(capabilities.display),
        UiModeRequest::WebUi | UiModeRequest::Headless => UiMode::WebUi,
        UiModeRequest::WebViewShell => UiMode::WebViewShell,
    };

    Ok(UiModeResolution {
        requested,
        effective,
        display: capabilities.display,
    })
}
