//! Owner-only host directory browsing for choosing a shared root.
//!
//! This runs in the local node process and only exposes directory names to the
//! authenticated owner session. Every path is canonicalized before it is
//! returned, so a selection always resolves to the real directory that the
//! file-share root validator will later re-check.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::file_share::error::{FileShareError, FileShareErrorCode, FileShareResult};

/// Maximum number of child directories returned in one reply. A directory with
/// more children still reports `truncated: true` and the owner can narrow the
/// selection by descending into a subdirectory first.
pub const MAX_OWNER_DIRECTORY_ENTRIES: usize = 500;

const MAX_OWNER_DIRECTORY_PATH_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerDirectoryEntry {
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerDirectoryRoot {
    /// `home`, `filesystem` or `drive`.
    pub kind: String,
    pub label: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerDirectoryListing {
    /// Canonical absolute path of the listed directory.
    pub path: String,
    /// Canonical parent directory, or `None` at a filesystem or drive root.
    pub parent: Option<String>,
    /// Native separator for paths on this host (`/` or `\`).
    pub separator: String,
    /// Quick-start locations for the picker (home directory, roots, drives).
    pub roots: Vec<OwnerDirectoryRoot>,
    /// Immediate child directories, sorted case-insensitively by name.
    pub entries: Vec<OwnerDirectoryEntry>,
    /// True when the listing stopped at [`MAX_OWNER_DIRECTORY_ENTRIES`].
    pub truncated: bool,
}

/// List child directories of `requested`, or the owner's home directory when
/// `requested` is empty. Non-directory entries and unreadable children are
/// skipped; an unreadable requested directory is reported as an error.
pub fn browse_owner_directories(requested: Option<&str>) -> FileShareResult<OwnerDirectoryListing> {
    let target = match requested.map(str::trim).filter(|value| !value.is_empty()) {
        Some(value) => validate_requested_path(value)?,
        None => default_start_directory(),
    };
    let canonical = fs::canonicalize(&target).map_err(|error| {
        FileShareError::io(FileShareErrorCode::RootUnavailable, "无法访问该目录", error)
    })?;
    let metadata = fs::metadata(&canonical).map_err(|error| {
        FileShareError::io(FileShareErrorCode::RootUnavailable, "无法读取该目录", error)
    })?;
    if !metadata.is_dir() {
        return Err(FileShareError::new(
            FileShareErrorCode::RootNotDirectory,
            "该路径不是文件夹",
        ));
    }

    let mut children = Vec::new();
    let mut truncated = false;
    let read_dir = fs::read_dir(&canonical).map_err(|error| {
        FileShareError::io(FileShareErrorCode::RootUnavailable, "无法读取该目录", error)
    })?;
    for entry in read_dir {
        let Ok(entry) = entry else { continue };
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let is_directory = if file_type.is_symlink() {
            fs::metadata(entry.path())
                .map(|metadata| metadata.is_dir())
                .unwrap_or(false)
        } else {
            file_type.is_dir()
        };
        if !is_directory {
            continue;
        }
        if children.len() >= MAX_OWNER_DIRECTORY_ENTRIES {
            truncated = true;
            break;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        children.push(OwnerDirectoryEntry {
            name,
            path: display_path(&entry.path()),
        });
    }
    children.sort_by(|left, right| {
        left.name
            .to_lowercase()
            .cmp(&right.name.to_lowercase())
            .then_with(|| left.name.cmp(&right.name))
    });

    Ok(OwnerDirectoryListing {
        path: display_path(&canonical),
        parent: canonical.parent().map(display_path),
        separator: std::path::MAIN_SEPARATOR.to_string(),
        roots: quick_roots(),
        entries: children,
        truncated,
    })
}

fn validate_requested_path(value: &str) -> FileShareResult<PathBuf> {
    if value.len() > MAX_OWNER_DIRECTORY_PATH_BYTES {
        return Err(FileShareError::new(
            FileShareErrorCode::RootInvalid,
            "目录路径过长",
        ));
    }
    if value.contains('\0') {
        return Err(FileShareError::new(
            FileShareErrorCode::RootInvalid,
            "目录路径无效",
        ));
    }
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(FileShareError::new(
            FileShareErrorCode::RootInvalid,
            "目录路径必须是绝对路径",
        ));
    }
    Ok(path)
}

fn default_start_directory() -> PathBuf {
    if let Some(home) = home_directory() {
        if home.is_dir() {
            return home;
        }
    }
    default_root_path()
}

fn default_root_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(root) = windows_drive_roots().into_iter().next() {
            return PathBuf::from(root.path);
        }
        PathBuf::from(r"C:\")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/")
    }
}

fn quick_roots() -> Vec<OwnerDirectoryRoot> {
    let mut roots = Vec::new();
    if let Some(home) = home_directory() {
        if home.is_dir() {
            roots.push(OwnerDirectoryRoot {
                kind: "home".to_string(),
                label: "主目录".to_string(),
                path: display_path(&fs::canonicalize(&home).unwrap_or(home)),
            });
        }
    }
    #[cfg(windows)]
    {
        let drives = windows_drive_roots();
        if drives.is_empty() {
            roots.push(OwnerDirectoryRoot {
                kind: "drive".to_string(),
                label: "C:".to_string(),
                path: r"C:\".to_string(),
            });
        } else {
            roots.extend(drives);
        }
    }
    #[cfg(not(windows))]
    {
        roots.push(OwnerDirectoryRoot {
            kind: "filesystem".to_string(),
            label: "/".to_string(),
            path: "/".to_string(),
        });
    }
    roots
}

fn home_directory() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                let drive = std::env::var_os("HOMEDRIVE")?;
                let path = std::env::var_os("HOMEPATH")?;
                if path.is_empty() {
                    return None;
                }
                let mut combined = drive;
                combined.push(path);
                Some(PathBuf::from(combined))
            })
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    ))]
    {
        std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(passwd_home_directory)
    }
    #[cfg(all(
        unix,
        not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios"
        ))
    ))]
    {
        std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    }
    #[cfg(not(any(windows, unix)))]
    {
        None
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
fn passwd_home_directory() -> Option<PathBuf> {
    use std::ffi::{CStr, OsString};
    use std::os::unix::ffi::OsStringExt;

    let mut buffer = vec![0 as libc::c_char; 4096];
    loop {
        let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let status = unsafe {
            libc::getpwuid_r(
                libc::getuid(),
                &mut passwd,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut result,
            )
        };
        if status == libc::ERANGE && buffer.len() < 65536 {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if status != 0 || result.is_null() || passwd.pw_dir.is_null() {
            return None;
        }
        let bytes = unsafe { CStr::from_ptr(passwd.pw_dir) }.to_bytes();
        if bytes.is_empty() {
            return None;
        }
        return Some(PathBuf::from(OsString::from_vec(bytes.to_vec())));
    }
}

#[cfg(windows)]
fn windows_drive_roots() -> Vec<OwnerDirectoryRoot> {
    let mask = unsafe { windows_sys::Win32::Storage::FileSystem::GetLogicalDrives() };
    if mask == 0 {
        return Vec::new();
    }
    let mut roots = Vec::new();
    for index in 0..26u32 {
        if mask & (1 << index) == 0 {
            continue;
        }
        let letter = (b'A' + index as u8) as char;
        roots.push(OwnerDirectoryRoot {
            kind: "drive".to_string(),
            label: format!("{letter}:"),
            path: format!("{letter}:\\"),
        });
    }
    roots
}

/// Render a canonical path without Windows' verbatim prefix so the owner can
/// select it and the shared-root input matches what they see in Explorer.
fn display_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(rest) = raw.strip_prefix("\\\\?\\UNC\\") {
            return format!("\\\\{rest}");
        }
        if let Some(rest) = raw.strip_prefix("\\\\?\\") {
            return rest.to_string();
        }
    }
    raw.into_owned()
}
