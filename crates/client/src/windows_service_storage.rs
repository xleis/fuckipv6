//! Private on-disk state for a LocalSystem service.

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use anyhow::{bail, Context, Result};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{LocalFree, ERROR_ALREADY_EXISTS};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetAce, GetSecurityDescriptorControl, IsWellKnownSid, WinBuiltinAdministratorsSid,
    WinLocalSystemSid, ACCESS_ALLOWED_ACE, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SE_DACL_PROTECTED,
};
use windows_sys::Win32::Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;

pub(crate) fn known_folder(id: &GUID) -> Result<PathBuf> {
    let mut path = null_mut();
    // SAFETY: the output pointer receives a NUL-terminated string allocated by COM.
    let status = unsafe { SHGetKnownFolderPath(id, 0, null_mut(), &mut path) };
    if status < 0 || path.is_null() {
        bail!("无法读取 Windows 系统目录 (HRESULT {status:#x})");
    }
    // SAFETY: SHGetKnownFolderPath succeeded, and the system string remains valid until freed.
    let os_path = unsafe {
        let len = (0..).take_while(|&index| *path.add(index) != 0).count();
        let value = OsString::from_wide(std::slice::from_raw_parts(path, len));
        CoTaskMemFree(path.cast());
        value
    };
    Ok(os_path.into())
}

struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: both Windows APIs used below allocate the descriptor through LocalAlloc.
            unsafe { LocalFree(self.0.cast()) };
        }
    }
}

pub(crate) fn restrict_secret_file(path: &Path) -> Result<()> {
    use windows_sys::Win32::Security::{SetFileSecurityW, PROTECTED_DACL_SECURITY_INFORMATION};

    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let acl: Vec<u16> = "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)\0"
        .encode_utf16()
        .collect();
    let mut descriptor = SecurityDescriptor(null_mut());
    // SAFETY: The strings are NUL terminated and the descriptor lives through both calls.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            acl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor.0,
            null_mut(),
        ) == 0
            || SetFileSecurityW(
                name.as_ptr(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor.0,
            ) == 0
        {
            return Err(io::Error::last_os_error()).context("无法限制凭据文件访问权限");
        }
    }
    Ok(())
}

pub(crate) fn prepare_private_directory(path: &Path) -> Result<()> {
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let acl: Vec<u16> = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)\0"
        .encode_utf16()
        .collect();
    let mut descriptor = SecurityDescriptor(null_mut());
    // SAFETY: the input and output buffers are valid for the API call.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            acl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor.0,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error()).context("无法创建服务目录访问规则");
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: both buffers remain valid through directory creation.
    if unsafe { CreateDirectoryW(name.as_ptr(), &attributes) } != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
        return Err(error).with_context(|| format!("无法创建服务目录 {}", path.display()));
    }
    if !is_private_directory(path, &name)? {
        bail!(
            "Windows 服务目录 {} 权限与预期不符；请将旧数据备份到受管理员保护的位置后重新安装",
            path.display()
        );
    }
    Ok(())
}

fn is_private_directory(path: &Path, name: &[u16]) -> Result<bool> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Ok(false);
    }
    let mut owner = null_mut();
    let mut acl = null_mut();
    let mut descriptor = SecurityDescriptor(null_mut());
    // SAFETY: returned pointers refer to the descriptor, which remains live below.
    let result = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor.0,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32))
            .context("无法读取 Windows 服务目录权限");
    }
    // SAFETY: inspect only pointers obtained on success from the system above.
    unsafe {
        if owner.is_null()
            || acl.is_null()
            || (IsWellKnownSid(owner, WinBuiltinAdministratorsSid) == 0
                && IsWellKnownSid(owner, WinLocalSystemSid) == 0)
        {
            return Ok(false);
        }
        let mut control = 0;
        let mut revision = 0;
        if GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) == 0
            || control & SE_DACL_PROTECTED == 0
            || (*acl).AceCount != 2
        {
            return Ok(false);
        }
        let mut administrators = false;
        let mut system = false;
        for index in 0..2 {
            let mut entry = null_mut();
            if GetAce(acl, index, &mut entry) == 0 || entry.is_null() {
                return Ok(false);
            }
            let header = &*entry.cast::<windows_sys::Win32::Security::ACE_HEADER>();
            // ACCESS_ALLOWED_ACE_TYPE. Both grants must inherit to children.
            if header.AceType != 0 || header.AceFlags & 3 != 3 {
                return Ok(false);
            }
            let entry = &*entry.cast::<ACCESS_ALLOWED_ACE>();
            if entry.Mask != windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS {
                return Ok(false);
            }
            let sid = std::ptr::addr_of!(entry.SidStart).cast_mut().cast();
            administrators |= IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0;
            system |= IsWellKnownSid(sid, WinLocalSystemSid) != 0;
        }
        Ok(administrators && system)
    }
}
