//! LocalSystem serves the desktop WebUI over a local, account-restricted pipe.

use std::net::SocketAddr;
use std::ptr::{addr_of_mut, null_mut};
use std::time::Duration;

use axum::serve::Listener;
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

const PIPE: &str = r"\\.\pipe\cc.xlei.fuckipv6.desktop.v1";

pub(super) struct DesktopListener {
    sid: String,
    pending: Option<NamedPipeServer>,
    origin: SocketAddr,
}

impl DesktopListener {
    pub(super) fn bind(sid: &str, origin: SocketAddr) -> std::io::Result<Self> {
        Ok(Self {
            sid: sid.to_owned(),
            pending: Some(create_pipe(sid, true)?),
            origin,
        })
    }
}

impl Listener for DesktopListener {
    type Io = NamedPipeServer;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let pipe = self
                .pending
                .take()
                .map(Ok)
                .unwrap_or_else(|| create_pipe(&self.sid, false));
            match pipe {
                Ok(pipe) => match pipe.connect().await {
                    Ok(()) => {
                        // Keep an instance open before giving the connected one away.
                        match create_pipe(&self.sid, false) {
                            Ok(next) => {
                                self.pending = Some(next);
                                return (pipe, self.origin);
                            }
                            Err(error) => tracing::warn!(%error, "无法创建后续桌面管道实例"),
                        }
                    }
                    Err(error) => tracing::warn!(%error, "无法接受桌面管道连接"),
                },
                Err(error) => tracing::warn!(%error, "无法监听桌面管道"),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.origin)
    }
}

fn create_pipe(sid: &str, first: bool) -> std::io::Result<NamedPipeServer> {
    // FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES. Granting
    // FILE_GENERIC_WRITE would also grant FILE_CREATE_PIPE_INSTANCE (0x4).
    // The runtime validates the numeric account SID before constructing SDDL.
    let descriptor: Vec<u16> = format!("O:SYD:P(A;;GA;;;SY)(A;;0x12018b;;;{sid})\0")
        .encode_utf16()
        .collect();
    let mut security: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: the SDDL is NUL-terminated and the returned buffer is freed below.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor.as_ptr(),
            SDDL_REVISION_1,
            &mut security,
            null_mut(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: security,
        bInheritHandle: 0,
    };
    // SAFETY: both the attributes and descriptor live through CreateNamedPipeW.
    let pipe = unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(PIPE, addr_of_mut!(attrs).cast())
    };
    // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe { LocalFree(security.cast()) };
    pipe
}
