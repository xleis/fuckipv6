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
    pub const fn desktop_shell_compiled() -> bool {
        cfg!(all(
            feature = "desktop-shell",
            any(
                target_os = "windows",
                target_os = "macos",
                all(target_os = "linux", target_env = "gnu")
            )
        ))
    }

    pub fn for_display(display: DisplayEnvironment) -> Self {
        if Self::desktop_shell_compiled() && display.has_desktop() {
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

        // System services run as root outside a graphical user's environment,
        // so display variables can be absent while a local desktop session is
        // active. Non-root shells without display variables (such as SSH) have
        // no usable display and should run in headless WebUI mode.
        #[cfg(target_os = "linux")]
        if unsafe { libc::geteuid() } == 0 {
            if let Some(desktop) =
                detect_linux_desktop_sockets(Path::new("/run/user"), Path::new("/tmp/.X11-unix"))
            {
                return desktop;
            }
        }

        environment
    }
}

#[cfg(target_os = "linux")]
fn wayland_socket_is_active(socket_path: &Path) -> bool {
    use fs2::FileExt;
    let mut lock_name = socket_path.as_os_str().to_os_string();
    lock_name.push(".lock");
    let lock_path = std::path::PathBuf::from(lock_name);
    if let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
    {
        return match file.try_lock_exclusive() {
            Ok(()) => {
                let _ = file.unlock();
                false
            }
            Err(error) => crate::fs_lock::is_contended(&error),
        };
    }
    std::os::unix::net::UnixStream::connect(socket_path).is_ok()
}

#[cfg(target_os = "linux")]
fn x11_socket_is_active(x11_socket_root: &Path, socket_name: &str) -> bool {
    let Some(display_num) = socket_name.strip_prefix('X') else {
        return false;
    };
    if display_num.is_empty() || !display_num.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Some(parent) = x11_socket_root.parent() else {
        return false;
    };
    let lock_path = parent.join(format!(".X{display_num}-lock"));
    let Ok(contents) = std::fs::read_to_string(&lock_path) else {
        return false;
    };
    let Ok(pid) = contents.trim().parse::<u32>() else {
        return false;
    };
    pid > 0 && Path::new("/proc").join(pid.to_string()).is_dir()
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
                    && wayland_socket_is_active(&candidate.path())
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
                .is_some_and(|name| x11_socket_is_active(x11_socket_root, name))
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
