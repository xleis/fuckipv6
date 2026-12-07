pub mod admin_recovery;
pub mod blacklist;
pub mod coordinator_candidates;
pub mod exit_availability;
pub mod exit_contribution;
mod groups;
pub mod invitations;
pub mod join_requests;
pub mod member_lifecycle;
pub mod members;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_file_read_distinguishes_missing_from_read_failure() {
        let directory = std::env::temp_dir().join(format!(
            "fuckipv6-coordinator-optional-file-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let missing = directory.join("missing.json");
        assert!(read_optional_file(&missing).unwrap().is_none());

        let existing = directory.join("existing.json");
        std::fs::write(&existing, b"saved bytes").unwrap();
        assert_eq!(
            read_optional_file(&existing).unwrap().unwrap(),
            b"saved bytes"
        );

        let error = read_optional_file(&directory).unwrap_err();
        assert!(error.to_string().contains(&directory.display().to_string()));
        assert!(error.to_string().contains("无法读取文件"));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn conditional_rollback_preserves_a_newer_write() {
        let directory = std::env::temp_dir().join(format!(
            "fuckipv6-coordinator-conditional-rollback-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("state.json");
        std::fs::write(&path, b"newer concurrent write").unwrap();

        let error = restore_file_if_current(
            &path,
            Some(b"previous"),
            b"this operation's write",
            |path, bytes| match bytes {
                Some(bytes) => std::fs::write(path, bytes).map_err(Into::into),
                None => std::fs::remove_file(path).map_err(Into::into),
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("已被其他写入修改"));
        assert_eq!(std::fs::read(&path).unwrap(), b"newer concurrent write");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn conditional_rollback_restores_previous_bytes() {
        let directory = std::env::temp_dir().join(format!(
            "fuckipv6-coordinator-conditional-rollback-restore-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("state.json");
        std::fs::write(&path, b"this operation's write").unwrap();

        restore_file_if_current(
            &path,
            Some(b"previous"),
            b"this operation's write",
            |path, bytes| match bytes {
                Some(bytes) => std::fs::write(path, bytes).map_err(Into::into),
                None => std::fs::remove_file(path).map_err(Into::into),
            },
        )
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"previous");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rollback_error_reports_original_and_restore_failures() {
        let error = rollback_error(
            anyhow::anyhow!("write failed"),
            Err(anyhow::anyhow!("restore failed")),
            "rollback failed",
        );
        let message = format!("{error:#}");
        assert!(message.contains("write failed"));
        assert!(message.contains("restore failed"));
    }
}
