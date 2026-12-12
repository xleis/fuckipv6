//! Prevent duplicate WebUI servers for one node authority.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{bail, Context, Result};
use fs2::FileExt;

const SURFACE_LOCK_FILE: &str = "ui-surface.lock";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UiSurfaceKind {
    WebUi,
}

impl UiSurfaceKind {
    fn label(self) -> &'static str {
        match self {
            Self::WebUi => "WebUI",
        }
    }
}

/// Exclusive ownership of the local WebUI server. The UI lease is independent
/// from node/control locks, so closing the UI leaves the data plane running.
#[derive(Debug)]
pub(crate) struct SurfaceLease {
    file: File,
}

impl Drop for SurfaceLease {
    fn drop(&mut self) {
        if let Err(error) = FileExt::unlock(&self.file) {
            tracing::warn!(%error, "释放 UI 表面独占锁失败");
        }
    }
}

pub(crate) fn acquire(kind: UiSurfaceKind) -> Result<SurfaceLease> {
    let directory = crate::local_ipc::runtime_directory()?;
    acquire_in(&directory, kind)
}

fn acquire_in(directory: &Path, kind: UiSurfaceKind) -> Result<SurfaceLease> {
    let path = directory.join(SURFACE_LOCK_FILE);
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .with_context(|| format!("无法打开 UI 表面锁 {}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("无法收紧 UI 表面锁权限 {}", path.display()))?;
    }

    match file.try_lock_exclusive() {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
            let owner = read_owner(&mut file).unwrap_or_else(|| "另一个".into());
            bail!("已有 {owner} 界面正在使用当前节点，请先关闭另一个界面");
        }
        Err(error) => {
            return Err(error).with_context(|| format!("无法锁定 UI 表面 {}", path.display()));
        }
    }

    file.set_len(0)
        .with_context(|| format!("无法清空 UI 表面锁 {}", path.display()))?;
    file.seek(SeekFrom::Start(0))
        .with_context(|| format!("无法定位 UI 表面锁 {}", path.display()))?;
    writeln!(file, "{}", kind.label())
        .with_context(|| format!("无法写入 UI 表面锁 {}", path.display()))?;
    file.flush()
        .with_context(|| format!("无法刷新 UI 表面锁 {}", path.display()))?;

    Ok(SurfaceLease { file })
}

fn read_owner(file: &mut File) -> Option<String> {
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut owner = String::new();
    file.take(64).read_to_string(&mut owner).ok()?;
    let owner = owner.trim();
    (owner == "WebUI").then(|| owner.to_string())
}
