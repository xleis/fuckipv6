//! 文件锁冲突的跨平台判断。

use std::io::{Error, ErrorKind};

/// fs2 在 Unix 上以 `WouldBlock` 表示锁被其他进程持有；Windows 上
/// `LockFileEx` 返回 `ERROR_LOCK_VIOLATION`（33），Rust 标准库把它归类为
/// `Uncategorized`，因此这里补上原始错误码判断。
pub(crate) fn is_contended(error: &Error) -> bool {
    error.kind() == ErrorKind::WouldBlock || is_windows_lock_violation(error)
}

#[cfg(windows)]
fn is_windows_lock_violation(error: &Error) -> bool {
    error.raw_os_error() == Some(33)
}

#[cfg(not(windows))]
fn is_windows_lock_violation(_error: &Error) -> bool {
    false
}
