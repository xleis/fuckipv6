//! Connect to the SCM-controlled pipe and verify its LocalSystem owner.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::time::Duration;

use tokio::net::windows::named_pipe::NamedPipeClient;
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_PIPE_BUSY, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{IsWellKnownSid, WinLocalSystemSid, OWNER_SECURITY_INFORMATION};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
    OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};

const PIPE: &str = r"\\.\pipe\cc.xlei.fuckipv6.desktop.v1";

pub(super) async fn connect_service() -> io::Result<NamedPipeClient> {
    for _ in 0..10 {
        match open_pipe() {
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            result => return result,
        }
    }
    Err(io::Error::from_raw_os_error(ERROR_PIPE_BUSY as i32))
}

fn open_pipe() -> io::Result<NamedPipeClient> {
    let name: Vec<u16> = OsStr::new(PIPE).encode_wide().chain([0]).collect();
    // Use specific write rights so the service can withhold create-instance rights.
    // SAFETY: name is NUL-terminated; the successful handle is owned by this function.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES,
            0,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let mut owner = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: the live pipe grants READ_CONTROL; the owner pointer refers into descriptor.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    let trusted =
        status == 0 && !owner.is_null() && unsafe { IsWellKnownSid(owner, WinLocalSystemSid) } != 0;
    if !descriptor.is_null() {
        // SAFETY: GetSecurityInfo allocated the descriptor with LocalAlloc.
        unsafe { LocalFree(descriptor.cast()) };
    }
    if !trusted {
        // SAFETY: the handle has not been transferred to Tokio.
        unsafe { CloseHandle(handle) };
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // SAFETY: This transfers ownership of an overlapped client handle to Tokio.
    unsafe { NamedPipeClient::from_raw_handle(handle.cast()) }
}
