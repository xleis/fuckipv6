pub mod admin_recovery;
pub mod blacklist;
pub mod coordinator_candidates;
pub mod exit_availability;
pub mod exit_region;
pub mod exit_contribution;
mod groups;
pub mod invitations;
pub mod join_requests;
pub mod member_lifecycle;
pub mod members;
pub mod network_activity;
pub mod revocation;
pub mod server;
pub mod session;
pub use groups::GroupRosterSource;

use anyhow::{Context, Result};
use std::path::Path;

/// Read a file that may legitimately not exist while preserving every other
/// filesystem error for the caller.
pub(crate) fn read_optional_file(path: &Path) -> Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("无法读取文件: {}", path.display())),
    }
}

/// Restore the previous bytes only while the file still contains this
/// operation's write. The caller must hold the file's write lock.
pub(crate) fn restore_file_if_current(
    path: &Path,
    previous: Option<&[u8]>,
    written: &[u8],
    restore: impl FnOnce(&Path, Option<&[u8]>) -> Result<()>,
) -> Result<()> {
    let current = read_optional_file(path)?;
    if current.as_deref() == previous {
        return Ok(());
    }
    if current.as_deref() != Some(written) {
        anyhow::bail!("文件在回滚前已被其他写入修改: {}", path.display());
    }
    restore(path, previous)
}

pub(crate) fn rollback_error(
    operation: anyhow::Error,
    rollback: Result<()>,
    description: &str,
) -> anyhow::Error {
    match rollback {
        Ok(()) => operation,
        Err(rollback_error) => {
            anyhow::anyhow!("{operation:#}; {description}: {rollback_error:#}")
        }
    }
}

pub(crate) fn combine_rollback_results(
    results: impl IntoIterator<Item = Result<()>>,
) -> Result<()> {
    let errors = results
        .into_iter()
        .filter_map(Result::err)
        .map(|error| format!("{error:#}"))
        .collect::<Vec<_>>();
    if errors.is_empty() {
        Ok(())
    } else {
        anyhow::bail!("{}", errors.join("; "))
    }
}
