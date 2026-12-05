//! The privileged service accepts desktop requests only from its configured UID.

use std::net::SocketAddr;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;

use anyhow::{bail, Context, Result};
use axum::serve::Listener;
use tokio::net::{UnixListener, UnixStream};

#[cfg(target_os = "linux")]
pub(super) const SOCKET_PATH: &str = "/run/fuckipv6-desktop/control.sock";

#[cfg(target_os = "macos")]
pub(super) const SOCKET_PATH: &str = "/var/run/fuckipv6-desktop/control.sock";

pub(super) struct DesktopListener {
    listener: UnixListener,
    operator_uid: u32,
    origin: SocketAddr,
}

impl DesktopListener {
    pub(super) fn bind(operator_uid: u32, origin: SocketAddr) -> Result<Self> {
        let path = Path::new(SOCKET_PATH);
        let directory = path.parent().expect("desktop socket has a parent");
        #[cfg(target_os = "macos")]
        match std::fs::create_dir(directory) {
            Ok(()) => std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755))?,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error).context("无法创建桌面服务运行目录"),
        }
        let metadata = std::fs::symlink_metadata(directory).context("桌面服务运行目录不可用")?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            bail!("桌面服务运行目录必须由 root 管理");
        }
        match std::fs::symlink_metadata(path) {
            Ok(existing) if existing.file_type().is_socket() && existing.uid() == 0 => {
                std::fs::remove_file(path).context("无法清理上次的桌面服务套接字")?;
            }
            Ok(_) => bail!("桌面服务套接字路径被占用"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("无法检查桌面服务套接字"),
        }
        let listener = UnixListener::bind(path).context("无法创建桌面服务套接字")?;
        // The socket mode permits connect(2). The kernel-provided UID below
        // authorizes each connection before any HTTP request is read.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
        Ok(Self {
            listener,
            operator_uid,
            origin,
        })
    }
}

impl Listener for DesktopListener {
    type Io = UnixStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, _) = Listener::accept(&mut self.listener).await;
            if stream
                .peer_cred()
                .is_ok_and(|peer| peer.uid() == self.operator_uid)
            {
                return (stream, self.origin);
            }
            tokio::task::yield_now().await;
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.origin)
    }
}
