use super::offload::{self, ReadFrame, VNET_LEN};
use anyhow::{Context, Result};
use fuckipv6_common::VirtualIps;

use crate::network_setup::{self, NetworkSetupError, NetworkSetupStage};
use std::fs::{File, OpenOptions};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tokio::time::{timeout, Instant};

const TUN_COMMAND_TIMEOUT: Duration = Duration::from_secs(1);
const TUN_ADDRESS_DELETE_TIMEOUT: Duration = Duration::from_millis(250);
const TUN_DELETE_TIMEOUT: Duration = Duration::from_secs(2);
const TUN_TX_QUEUE_LENGTH: u32 = 128;
// Missing from some libc releases even when the running Linux kernel supports
// it. This asks TUN to stop its queue when the userspace ring is full so the
// attached qdisc can apply backpressure rather than bypassing it and dropping.
const IFF_NAPI: libc::c_int = 0x0010;
const IFF_BACKPRESSURE: libc::c_int = 0x0080;

pub struct LinuxTun {
    reader: Arc<AsyncFd<File>>,
    offload: Option<Arc<tokio::sync::Mutex<ReadFrame>>>,
    udp_offload: bool,
    mtu: usize,
    write_scratch: Vec<u8>,
    writer: Arc<AsyncFd<File>>,
    // This is deliberately the final field. On the last handle, the reader and
    // writer descriptors close before `LinkLifetime::drop` starts link removal.
    lifetime: Arc<LinkLifetime>,
}

struct LinkLifetime {
    name: String,
    virtual_ips: VirtualIps,
    close_requested: AtomicBool,
    deletion_started: AtomicBool,
}

impl LinkLifetime {
    fn new(name: String, virtual_ips: VirtualIps) -> Self {
        Self {
            name,
            virtual_ips,
            close_requested: AtomicBool::new(false),
            deletion_started: AtomicBool::new(false),
        }
    }
}

struct DeletionClaim<'a> {
    started: &'a AtomicBool,
    completed: bool,
}

impl<'a> DeletionClaim<'a> {
    fn acquire(started: &'a AtomicBool) -> Option<Self> {
        started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self {
                started,
                completed: false,
            })
    }

    fn complete(mut self) {
        self.completed = true;
    }
}

impl Drop for DeletionClaim<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.started.store(false, Ordering::Release);
        }
    }
}

impl Drop for LinkLifetime {
    fn drop(&mut self) {
        let Some(_claim) = DeletionClaim::acquire(&self.deletion_started) else {
            return;
        };

        tracing::info!("正在释放 TUN 网卡资源: {}", self.name);
        if let Err(error) = delete_link_sync_bounded(&self.name, TUN_DELETE_TIMEOUT) {
            tracing::warn!(%error, "释放 TUN 网卡资源失败: {}", self.name);
        }
    }
}

impl Clone for LinuxTun {
    fn clone(&self) -> Self {
        Self {
            reader: self.reader.clone(),
            offload: self.offload.clone(),
            udp_offload: self.udp_offload,
            mtu: self.mtu,
            write_scratch: Vec::new(),
            writer: self.writer.clone(),
            lifetime: Arc::clone(&self.lifetime),
        }
    }
}

impl LinuxTun {
    #[allow(dead_code)]
    pub async fn create(name: &str, ip: Ipv6Addr, prefix_len: u8, mtu: u16) -> Result<Self> {
        Self::create_dual_stack(name, &VirtualIps::from_ipv6(ip), 24, prefix_len, mtu).await
    }

    pub async fn create_dual_stack(
        name: &str,
        virtual_ips: &VirtualIps,
        ipv4_prefix: u8,
        ipv6_prefix: u8,
        mtu: u16,
    ) -> Result<Self> {
        tracing::info!(
            "正在创建 TUN 虚拟网卡: {} (双栈模式: {:?})",
            name,
            virtual_ips
        );

        validate_tun_inputs(name, mtu).map_err(|error| {
            anyhow::Error::new(NetworkSetupError::new(
                NetworkSetupStage::TunCreate,
                error.to_string(),
            ))
        })?;

        // 用 ip tuntap 命令创建设备（这样会有 IPv6/IPv4 支持）
        create_tun_link(name).await?;

        let ips = virtual_ips.clone();
        let setup_result = async {
            configure_link(name, mtu).await?;
            if let Some(ipv4) = ips.ipv4 {
                configure_ipv4_address(name, ipv4, ipv4_prefix).await?;
            }
            if let Some(ipv6) = ips.ipv6 {
                configure_ipv6_address(name, ipv6).await?;
            }
            // Linux refuses a device route while the TUN is still down. Addresses
            // must be configured first so the connected prefixes exist, then the
            // link can be raised before adding explicit routes.
            bring_link_up(name).await?;
            if let Some(ipv4) = ips.ipv4 {
                configure_ipv4_route(name, ipv4, ipv4_prefix).await?;
            }
            if let Some(ipv6) = ips.ipv6 {
                configure_ipv6_route(name, ipv6, ipv6_prefix).await?;
            }

            let (reader, vnet, udp_offload) = open_tun_device(name).await?;
            let writer_fd = duplicate_fd(reader.as_raw_fd()).context("复制 TUN 文件描述符失败")?;
            // SAFETY: duplicate_fd returned a new owned descriptor, and File
            // assumes responsibility for closing it exactly once.
            let writer_file = unsafe { File::from_raw_fd(writer_fd) };

            // SAFETY: both values are owning `File`s whose descriptors stay
            // open and unchanged for the complete lifetime of their AsyncFd
            // wrappers.
            let reader = unsafe { AsyncFd::register(reader) }.context("注册 TUN 读事件失败")?;
            // SAFETY: `writer_file` owns the duplicated descriptor and retains
            // it until this `AsyncFd` is dropped.
            let writer =
                unsafe { AsyncFd::register(writer_file) }.context("注册 TUN 写事件失败")?;

            Ok::<_, anyhow::Error>((reader, writer, vnet, udp_offload))
        }
        .await;

        let (reader, writer, vnet, udp_offload) =
            cleanup_after_failed_setup(setup_result, || async {
                if let Err(error) = delete_link(name).await {
                    tracing::error!(%error, "删除初始化失败的 TUN 设备时出错: {}", name);
                }
            })
            .await
            .map_err(|error| network_setup::ensure_stage(error, NetworkSetupStage::TunCreate))?;

        tracing::info!("TUN 设备已完全配置并打开: {}", name);

        Ok(Self {
            reader: Arc::new(reader),
            offload: vnet.then(|| Arc::new(tokio::sync::Mutex::new(ReadFrame::default()))),
            udp_offload,
            mtu: mtu.into(),
            write_scratch: Vec::new(),
            writer: Arc::new(writer),
            lifetime: Arc::new(LinkLifetime::new(name.to_string(), virtual_ips.clone())),
        })
    }

    pub fn name(&self) -> &str {
        &self.lifetime.name
    }

    #[allow(dead_code)]
    pub fn virtual_ips(&self) -> &VirtualIps {
        &self.lifetime.virtual_ips
    }

    #[allow(dead_code)]
    pub fn ip(&self) -> Ipv6Addr {
        self.lifetime.virtual_ips.primary_ipv6()
    }

    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if let Some(offload) = &self.offload {
            let mut frame = offload.lock().await;
            return Ok(self.read_offload(&mut frame, buf, true).await?.unwrap_or(0));
        }
        self.reader
            .async_io(Interest::READABLE, |reader| {
                read_fd(reader.as_raw_fd(), buf)
            })
            .await
            .context("Failed to read from TUN device")
    }

    /// Drain whole packets, including pending segments from a previous read.
    pub async fn read_batch(&mut self, buffers: &mut [&mut [u8]]) -> Result<Vec<usize>> {
        if let Some(offload) = &self.offload {
            let mut frame = offload.lock().await;
            let mut lengths = Vec::with_capacity(buffers.len());
            for buffer in buffers {
                match self
                    .read_offload(&mut frame, buffer, lengths.is_empty())
                    .await
                {
                    Ok(Some(0)) if lengths.is_empty() => {
                        lengths.push(0);
                        break;
                    }
                    Ok(Some(len)) if len > 0 => lengths.push(len),
                    Ok(_) => break,
                    Err(error) if lengths.is_empty() => return Err(error.into()),
                    Err(error) => {
                        tracing::warn!(%error, "Failed to drain TUN offload batch");
                        break;
                    }
                }
            }
            return Ok(lengths);
        }
        let Some(first) = buffers.first_mut() else {
            return Ok(Vec::new());
        };
        let first_len = self.read(first).await;

        let (lengths, drain_error) =
            collect_read_batch(first_len, &mut buffers[1..], |buffer| self.try_read(buffer))?;
        if let Some(error) = drain_error {
            // The first packet is already valid. Keep the successful prefix so
            // a transient drain failure cannot terminate the reader task.
            tracing::warn!(
                %error,
                packets = lengths.len(),
                "读取 TUN 批次后续数据包失败，返回已成功读取的前缀"
            );
        }
        Ok(lengths)
    }

    async fn read_offload(
        &self,
        frame: &mut ReadFrame,
        output: &mut [u8],
        wait: bool,
    ) -> io::Result<Option<usize>> {
        loop {
            if let Some(len) = frame.take(output)? {
                return Ok(Some(len));
            }
            let read = |fd: &File| read_fd(fd.as_raw_fd(), frame.buffer());
            let bytes = if wait {
                self.reader.async_io(Interest::READABLE, read).await
            } else {
                self.reader.try_io(Interest::READABLE, read)
            };
            match bytes {
                Ok(0) => return Ok(Some(0)),
                Ok(bytes) => {
                    if let Err(error) = frame.prepare(bytes, self.mtu) {
                        tracing::debug!(%error, "Discarding unsupported TUN frame");
                        tokio::task::consume_budget().await;
                    }
                }
                Err(error) if !wait && error.kind() == io::ErrorKind::WouldBlock => {
                    return Ok(None)
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn try_read(&mut self, buf: &mut [u8]) -> Result<Option<usize>> {
        match self.reader.try_io(Interest::READABLE, |reader| {
            read_fd(reader.as_raw_fd(), buf)
        }) {
            Ok(length) => Ok(Some(length)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error).context("Failed to drain readable TUN batch"),
        }
    }

    pub async fn write(&mut self, packet: &[u8]) -> Result<()> {
        self.write_frame(packet, false).await
    }

    async fn write_frame(&self, packet: &[u8], aggregated: bool) -> Result<()> {
        let vnet = self.offload.is_some() && !aggregated;
        let expected = packet.len() + if vnet { VNET_LEN } else { 0 };
        let written = self
            .writer
            .async_io(Interest::WRITABLE, |writer| {
                if vnet {
                    write_with_vnet(writer.as_raw_fd(), packet)
                } else {
                    write_fd(writer.as_raw_fd(), packet)
                }
            })
            .await
            .context("Failed to write to TUN device")?;
        anyhow::ensure!(
            written == expected,
            "TUN short write: {written} of {expected} bytes"
        );
        Ok(())
    }

    /// Aggregate adjacent TCP segments while keeping one result per packet.
    pub async fn write_batch(&mut self, packets: &[&[u8]]) -> Vec<Result<()>> {
        let mut results = Vec::with_capacity(packets.len());
        let mut frame = std::mem::take(&mut self.write_scratch);
        let mut remaining = packets;
        while let Some((packet, tail)) = remaining.split_first() {
            if self.offload.is_some() && !tail.is_empty() {
                let count = offload::coalesce(remaining, &mut frame, self.udp_offload);
                if count > 1 {
                    match self.write_frame(&frame, true).await {
                        Ok(()) => {
                            results.extend((0..count).map(|_| Ok(())));
                            remaining = &remaining[count..];
                            continue;
                        }
                        // A rejected aggregate has not reached the interface.
                        Err(error)
                            if error.downcast_ref::<io::Error>().is_some_and(|e| {
                                matches!(
                                    e.raw_os_error(),
                                    Some(libc::EINVAL | libc::EIO | libc::EMSGSIZE)
                                )
                            }) =>
                        {
                            tracing::debug!(%error, "TUN rejected aggregate; writing individual packets");
                            for packet in &remaining[..count] {
                                results.push(self.write_frame(packet, false).await);
                            }
                            remaining = &remaining[count..];
                            continue;
                        }
                        Err(error) => {
                            results.push(Err(error));
                            results.extend(
                                (1..count)
                                    .map(|_| Err(anyhow::anyhow!("TUN aggregate write failed"))),
                            );
                            remaining = &remaining[count..];
                            continue;
                        }
                    }
                }
            }
            results.push(self.write_frame(packet, false).await);
            remaining = tail;
        }
        self.write_scratch = frame;
        results
    }

    /// 请求删除 TUN 设备。
    ///
    /// 生命周期由所有 clone 共享。只要还有其他 handle 存活，本方法只记录
    /// 关闭请求并成功返回，不会删除链路；最后一个 handle 显式调用本方法或
    /// 被 drop 时才执行一次实际删除。这样任一 clone 都不会使其他 clone 的
    /// 链路失效。
    pub async fn delete(&mut self) -> Result<()> {
        if self.lifetime.close_requested.swap(true, Ordering::AcqRel) {
            tracing::debug!("重复的 TUN 关闭请求: {}", self.lifetime.name);
        }

        if !request_link_close(&self.lifetime) {
            tracing::warn!(
                "TUN 设备仍被其他 clone 使用，删除被延迟: {}",
                self.lifetime.name
            );
            anyhow::bail!(
                "TUN 设备 {} 仍被其他任务持有，删除未完成",
                self.lifetime.name
            );
        }

        tracing::info!("正在删除 TUN 设备: {}", self.lifetime.name);
        let Some(claim) = DeletionClaim::acquire(&self.lifetime.deletion_started) else {
            tracing::debug!("TUN 设备删除已启动: {}", self.lifetime.name);
            return Ok(());
        };
        let deadline = Instant::now() + TUN_DELETE_TIMEOUT;

        if let Some(ipv6) = self.lifetime.virtual_ips.ipv6 {
            let addr_cmd = format!("{}/128", ipv6);
            let mut command = tokio::process::Command::new("ip");
            command
                .args(["-6", "addr", "del", &addr_cmd, "dev", &self.lifetime.name])
                .stderr(std::process::Stdio::null());
            let time_limit = command_time_remaining(deadline).min(TUN_ADDRESS_DELETE_TIMEOUT);
            let _ = run_command_async_bounded(command, time_limit).await;
        }

        if let Some(ipv4) = self.lifetime.virtual_ips.ipv4 {
            let addr_cmd = format!("{}/32", ipv4);
            let mut command = tokio::process::Command::new("ip");
            command
                .args(["addr", "del", &addr_cmd, "dev", &self.lifetime.name])
                .stderr(std::process::Stdio::null());
            let time_limit = command_time_remaining(deadline).min(TUN_ADDRESS_DELETE_TIMEOUT);
            let _ = run_command_async_bounded(command, time_limit).await;
        }

        delete_link_with_timeout(&self.lifetime.name, command_time_remaining(deadline)).await?;
        claim.complete();
        tracing::info!("TUN 设备已删除");

        Ok(())
    }
}

fn request_link_close(lifetime: &Arc<LinkLifetime>) -> bool {
    lifetime.close_requested.store(true, Ordering::Release);
    Arc::strong_count(lifetime) == 1
}

fn collect_read_batch<E, F>(
    first: std::result::Result<usize, E>,
    buffers: &mut [&mut [u8]],
    mut drain: F,
) -> std::result::Result<(Vec<usize>, Option<E>), E>
where
    F: FnMut(&mut [u8]) -> std::result::Result<Option<usize>, E>,
{
    let first_len = first?;
    let mut lengths = vec![first_len];
    if first_len == 0 {
        return Ok((lengths, None));
    }

    for buffer in buffers {
        match drain(buffer) {
            // A zero-length read means EOF. The first EOF is retained as a
            // sentinel so the reader can stop, but an EOF encountered while
            // draining after valid packets must not be forwarded as an extra
            // zero-length entry.
            Ok(Some(0)) | Ok(None) => break,
            Ok(Some(length)) => lengths.push(length),
            Err(error) => return Ok((lengths, Some(error))),
        }
    }

    Ok((lengths, None))
}

async fn cleanup_after_failed_setup<T, F, Fut>(setup: Result<T>, cleanup: F) -> Result<T>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    match setup {
        Ok(value) => Ok(value),
        Err(error) => {
            cleanup().await;
            Err(error)
        }
    }
}

fn validate_tun_inputs(name: &str, mtu: u16) -> Result<()> {
    if name.trim().is_empty() {
        anyhow::bail!("TUN 设备名称不能为空");
    }

    if mtu < 1280 {
        anyhow::bail!("IPv6 TUN MTU 不能小于 1280");
    }

    Ok(())
}

fn read_fd(fd: std::os::fd::RawFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: buf is valid for writes for buf.len() bytes and fd is a live TUN
    // descriptor owned by the AsyncFd registration.
    let read = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if read < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(read as usize)
    }
}

fn write_fd(fd: std::os::fd::RawFd, buf: &[u8]) -> io::Result<usize> {
    // SAFETY: buf is valid for reads for buf.len() bytes and fd is a live TUN
    // descriptor owned by the AsyncFd registration.
    let written = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    if written < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(written as usize)
    }
}

fn write_with_vnet(fd: std::os::fd::RawFd, payload: &[u8]) -> io::Result<usize> {
    let header = [0u8; VNET_LEN];
    let vectors = [&header[..], payload].map(|bytes| libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    });
    // SAFETY: both slices are live for the synchronous writev.
    let written = unsafe { libc::writev(fd, vectors.as_ptr(), 2) };
    if written < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(written as usize)
    }
}

fn duplicate_fd(fd: std::os::fd::RawFd) -> std::io::Result<std::os::fd::RawFd> {
    // SAFETY: dup returns a new descriptor on success and -1 on failure.
    let duplicated = unsafe { libc::dup(fd) };
    if duplicated < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(duplicated)
    }
}

fn classify_create_error(stderr: &str, name: &str) -> NetworkSetupError {
    let classified = network_setup::command_failure(NetworkSetupStage::TunCreate, stderr);
    match classified.stage() {
        NetworkSetupStage::DeviceUnavailable => NetworkSetupError::new(
            NetworkSetupStage::DeviceUnavailable,
            format!("TUN device {name} is unavailable: {}", stderr.trim()),
        ),
        NetworkSetupStage::PermissionDenied => NetworkSetupError::new(
            NetworkSetupStage::PermissionDenied,
            format!("permission denied creating TUN device {name}"),
        ),
        _ => NetworkSetupError::new(
            NetworkSetupStage::TunCreate,
            format!("TUN device {name} creation failed: {}", stderr.trim()),
        ),
    }
}

fn existing_tun_conflict(stderr: &str) -> bool {
    let stderr = stderr.to_ascii_lowercase();
    stderr.contains("file exists") || stderr.contains("device or resource busy")
}

async fn create_tun_link(name: &str) -> Result<()> {
    let output = run_tuntap_add(name).await?;
    if output.status.success() {
        tracing::debug!("已通过 ip tuntap 成功创建 TUN 虚拟设备");
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    if !existing_tun_conflict(&stderr) {
        tracing::error!("创建 TUN 网卡失败: {}", stderr);
        return Err(anyhow::Error::new(classify_create_error(&stderr, name)));
    }

    // `ip tuntap add` creates a persistent link. A SIGKILL can therefore leave
    // the link, addresses and routes behind after the owning descriptors close.
    // Probe exclusive access before deleting it: an actively owned TUN is busy
    // and must remain fail-closed, while an orphaned TUN can be safely replaced.
    match open_tun_device(name).await {
        Ok(probe) => {
            drop(probe);
            tracing::warn!(tun = %name, "检测到崩溃残留的 TUN 网卡，正在安全接管并重建");
        }
        Err(error) => {
            tracing::error!(tun = %name, %error, "既有 TUN 网卡仍被占用，拒绝接管");
            return Err(anyhow::Error::new(classify_create_error(&stderr, name)));
        }
    }

    delete_link(name).await?;
    let retry = run_tuntap_add(name).await?;
    if retry.status.success() {
        tracing::info!(tun = %name, "已替换崩溃残留的 TUN 网卡");
        return Ok(());
    }

    let retry_stderr = String::from_utf8_lossy(&retry.stderr);
    tracing::error!("重建 TUN 网卡失败: {}", retry_stderr);
    Err(anyhow::Error::new(classify_create_error(
        &retry_stderr,
        name,
    )))
}

async fn run_tuntap_add(name: &str) -> Result<std::process::Output> {
    let mut command = tokio::process::Command::new("ip");
    command.args(["tuntap", "add", "mode", "tun", "name", name]);
    match run_command_async_bounded(command, TUN_COMMAND_TIMEOUT).await {
        Ok(output) => Ok(output),
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            Err(anyhow::Error::new(NetworkSetupError::new(
                NetworkSetupStage::ToolUnavailable,
                "ip command not found",
            )))
        }
        Err(error) => Err(error).map_err(|error| {
            anyhow::Error::new(NetworkSetupError::new(
                NetworkSetupStage::TunCreate,
                format!("execute ip tuntap add: {error}"),
            ))
        }),
    }
}

async fn configure_link(name: &str, mtu: u16) -> Result<()> {
    let mtu = mtu.to_string();
    let tx_queue_length = TUN_TX_QUEUE_LENGTH.to_string();
    let mtu_output = tokio::process::Command::new("ip")
        .args([
            "link",
            "set",
            name,
            "mtu",
            &mtu,
            "txqueuelen",
            &tx_queue_length,
        ])
        .output()
        .await
        .map_err(|error| {
            anyhow::Error::new(NetworkSetupError::new(
                NetworkSetupStage::RouteSetup,
                format!("set TUN MTU and transmit queue length: {error}"),
            ))
        })?;

    if !mtu_output.status.success() {
        let stderr = String::from_utf8_lossy(&mtu_output.stderr);
        tracing::error!("设置 TUN MTU 失败: {}", stderr);
        return Err(anyhow::Error::new(NetworkSetupError::new(
            NetworkSetupStage::RouteSetup,
            format!("set TUN MTU and transmit queue length: {}", stderr.trim()),
        )));
    }

    tracing::debug!(
        "TUN 设备 MTU 已设置为 {}，发送队列长度为 {}",
        mtu,
        TUN_TX_QUEUE_LENGTH
    );
    Ok(())
}

async fn configure_ipv6_address(name: &str, ip: Ipv6Addr) -> Result<()> {
    let addr_cmd = format!("{}/128", ip);
    tracing::debug!("正在为网卡 {} 添加 IPv6 地址: {}", name, addr_cmd);

    let addr_status = tokio::process::Command::new("ip")
        .args(["-6", "addr", "add", &addr_cmd, "dev", name])
        .output()
        .await
        .map_err(|error| {
            anyhow::Error::new(NetworkSetupError::new(
                NetworkSetupStage::AddressConflict,
                format!("add IPv6 address: {error}"),
            ))
        })?;

    if addr_status.status.success() {
        tracing::info!("IPv6 地址配置成功: {}", addr_cmd);
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&addr_status.stderr);
    let stdout = String::from_utf8_lossy(&addr_status.stdout);
    tracing::error!("配置 IPv6 地址失败，退出码: {}", addr_status.status);
    if !stderr.is_empty() {
        tracing::error!("stderr: {}", stderr.trim());
    }
    if !stdout.is_empty() {
        tracing::error!("stdout: {}", stdout.trim());
    }

    Err(anyhow::Error::new(network_setup::command_failure(
        NetworkSetupStage::AddressConflict,
        stderr.as_ref(),
    )))
}

async fn configure_ipv4_address(name: &str, ip: Ipv4Addr, prefix_len: u8) -> Result<()> {
    let addr_cmd = format!("{}/{}", ip, prefix_len);
    tracing::debug!("正在为网卡 {} 添加 IPv4 地址: {}", name, addr_cmd);

    let status = tokio::process::Command::new("ip")
        .args(["addr", "add", &addr_cmd, "dev", name])
        .output()
        .await
        .map_err(|error| {
            anyhow::Error::new(NetworkSetupError::new(
                NetworkSetupStage::AddressConflict,
                format!("add IPv4 address: {error}"),
            ))
        })?;

    if status.status.success() {
        tracing::info!("IPv4 地址配置成功: {}", addr_cmd);
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&status.stderr);
    let stdout = String::from_utf8_lossy(&status.stdout);
    tracing::error!("配置 IPv4 地址失败，退出码: {}", status.status);
    if !stderr.is_empty() {
        tracing::error!("stderr: {}", stderr.trim());
    }
    if !stdout.is_empty() {
        tracing::error!("stdout: {}", stdout.trim());
    }

    Err(anyhow::Error::new(network_setup::command_failure(
        NetworkSetupStage::AddressConflict,
        stderr.as_ref(),
    )))
}

async fn bring_link_up(name: &str) -> Result<()> {
    tracing::debug!("正在启用 TUN 网卡: {}", name);
    let up_output = tokio::process::Command::new("ip")
        .args(["link", "set", name, "up"])
        .output()
        .await
        .map_err(|error| {
            anyhow::Error::new(NetworkSetupError::new(
                NetworkSetupStage::RouteSetup,
                format!("bring TUN link up: {error}"),
            ))
        })?;

    if !up_output.status.success() {
        let stderr = String::from_utf8_lossy(&up_output.stderr);
        tracing::error!("启用 TUN 网卡失败: {}", stderr);
        return Err(anyhow::Error::new(network_setup::command_failure(
            NetworkSetupStage::RouteSetup,
            stderr.as_ref(),
        )));
    }

    tracing::debug!("TUN 网卡 {} 已就绪 (UP)", name);
    Ok(())
}

fn metric_for_device(name: &str) -> u32 {
    let mut hash: u32 = 0;
    for b in name.bytes() {
        hash = hash.wrapping_mul(31).wrapping_add(b as u32);
    }
    1000 + (hash % 1000)
}

async fn configure_ipv6_route(name: &str, ip: Ipv6Addr, prefix_len: u8) -> Result<()> {
    let mask = if prefix_len == 0 {
        0
    } else {
        (!0u128) << (128 - prefix_len)
    };
    let net = Ipv6Addr::from(u128::from(ip) & mask);
    let route_cmd = format!("{}/{}", net, prefix_len);
    let metric = metric_for_device(name).to_string();
    tracing::debug!(
        "Adding IPv6 route: {} to device: {} (metric: {})",
        route_cmd,
        name,
        metric
    );
    let route_status = tokio::process::Command::new("ip")
        .args([
            "-6", "route", "add", &route_cmd, "dev", name, "metric", &metric,
        ])
        .output()
        .await;

    match route_status {
        Ok(output) if output.status.success() => {
            tracing::info!(
                "IPv6 路由配置成功: {} (dev {}, metric {})",
                route_cmd,
                name,
                metric
            );
            Ok(())
        }
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            tracing::warn!("配置 IPv6 路由失败: {}", stderr.trim());
            Err(anyhow::Error::new(network_setup::command_failure(
                NetworkSetupStage::RouteSetup,
                stderr.as_ref(),
            )))
        }
        Err(error) => Err(anyhow::Error::new(NetworkSetupError::new(
            NetworkSetupStage::RouteSetup,
            format!("execute ip -6 route add: {error}"),
        ))),
    }
}

async fn configure_ipv4_route(name: &str, ip: Ipv4Addr, prefix_len: u8) -> Result<()> {
    let mask = if prefix_len == 0 {
        0
    } else {
        (!0u32) << (32 - prefix_len)
    };
    let net = Ipv4Addr::from(u32::from(ip) & mask);
    let route_cmd = format!("{}/{}", net, prefix_len);
    let metric = metric_for_device(name).to_string();
    tracing::debug!(
        "Adding IPv4 route: {} to device: {} (metric: {})",
        route_cmd,
        name,
        metric
    );

    let route_status = tokio::process::Command::new("ip")
        .args(["route", "add", &route_cmd, "dev", name, "metric", &metric])
        .output()
        .await;

    match route_status {
        Ok(output) if output.status.success() => {
            tracing::info!("IPv4 路由配置成功: {}", route_cmd);
            Ok(())
        }
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            tracing::warn!("配置 IPv4 路由失败: {}", stderr.trim());
            Err(anyhow::Error::new(network_setup::command_failure(
                NetworkSetupStage::RouteSetup,
                stderr.as_ref(),
            )))
        }
        Err(error) => Err(anyhow::Error::new(NetworkSetupError::new(
            NetworkSetupStage::RouteSetup,
            format!("execute ip route add: {error}"),
        ))),
    }
}

async fn open_tun_device(name: &str) -> Result<(File, bool, bool)> {
    let name = name.to_owned();
    tokio::task::spawn_blocking(move || {
        let backpressure = std::env::var_os("FUCKIPV6_DISABLE_TUN_BACKPRESSURE").is_none();
        let napi = std::env::var_os("FUCKIPV6_ENABLE_TUN_NAPI").is_some();
        if std::env::var_os("FUCKIPV6_DISABLE_TUN_OFFLOAD").is_none() {
            match attach_tun_with_features(&name, true, backpressure, napi) {
                Ok((file, udp_offload)) => return Ok((file, true, udp_offload)),
                Err(error) => tracing::debug!(%error, "TUN offload unavailable"),
            }
        }
        attach_tun_with_features(&name, false, backpressure, napi)
            .map(|(file, _)| (file, false, false))
    })
    .await
    .context("TUN open blocking task failed to join")?
    .context("打开 TUN 设备失败")
}

fn attach_tun_with_features(
    name: &str,
    vnet: bool,
    enable_backpressure: bool,
    enable_napi: bool,
) -> io::Result<(File, bool)> {
    if enable_napi {
        match attach_tun(name, vnet, enable_backpressure, true) {
            Ok(attached) => {
                tracing::info!(tun = name, "TUN NAPI enabled");
                if enable_backpressure {
                    tracing::info!(tun = name, "TUN qdisc backpressure enabled");
                }
                return Ok(attached);
            }
            Err(error) => {
                // Older kernels may not support the optional NAPI flags. Retry
                // with backpressure preserved before falling back further.
                tracing::debug!(tun = name, %error, "TUN NAPI unavailable");
            }
        }
    }

    if !enable_backpressure {
        return attach_tun(name, vnet, false, false);
    }

    match attach_tun(name, vnet, true, false) {
        Ok(attached) => {
            tracing::info!(tun = name, "TUN qdisc backpressure enabled");
            Ok(attached)
        }
        Err(error) => {
            // IFF_BACKPRESSURE is not available on older kernels. Retain the
            // existing TUN behavior there instead of making the interface
            // unusable; offload negotiation is retried independently.
            tracing::debug!(tun = name, %error, "TUN qdisc backpressure unavailable");
            attach_tun(name, vnet, false, false)
        }
    }
}

fn attach_tun(name: &str, vnet: bool, backpressure: bool, napi: bool) -> io::Result<(File, bool)> {
    if name.len() >= libc::IFNAMSIZ || name.as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TUN name",
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/net/tun")?;
    // SAFETY: ifreq is a C structure of integers, arrays and a union. The
    // kernel reads only the initialized name and flags for TUNSETIFF.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (out, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *out = byte as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = tun_ifreq_flags(vnet, backpressure, napi);
    let fd = file.as_raw_fd();
    // SAFETY: fd is live and request is a writable ifreq.
    if unsafe { libc::ioctl(fd, libc::TUNSETIFF, &mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if vnet {
        let size = VNET_LEN as libc::c_int;
        let features = (libc::TUN_F_CSUM | libc::TUN_F_TSO4 | libc::TUN_F_TSO6) as libc::c_ulong;
        // SAFETY: size is a live c_int. The offload flags are passed by value.
        if unsafe { libc::ioctl(fd, libc::TUNSETVNETHDRSZ, &size) } < 0
            || unsafe { libc::ioctl(fd, libc::TUNSETOFFLOAD, features) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let udp = (libc::TUN_F_USO4 | libc::TUN_F_USO6) as libc::c_ulong;
        // Older kernels reject the optional UDP flags while retaining TCP.
        // SAFETY: the fd is live and the feature bits are passed by value.
        let udp_offload = unsafe { libc::ioctl(fd, libc::TUNSETOFFLOAD, features | udp) } == 0;
        return Ok((file, udp_offload));
    } else {
        // A failed negotiation may have attached to the persistent interface.
        // Clear its offload features before switching back to raw packets.
        // SAFETY: TUNSETOFFLOAD takes an integer by value.
        let _ = unsafe { libc::ioctl(fd, libc::TUNSETOFFLOAD, 0 as libc::c_ulong) };
    }
    Ok((file, false))
}

fn tun_ifreq_flags(vnet: bool, backpressure: bool, napi: bool) -> libc::c_short {
    // IFF_NAPI_FRAGS is TAP-only; TUN supports IFF_NAPI but rejects FRAGS.
    let flags = libc::IFF_TUN
        | libc::IFF_NO_PI
        | if vnet { libc::IFF_VNET_HDR } else { 0 }
        | if napi { IFF_NAPI } else { 0 }
        | if backpressure { IFF_BACKPRESSURE } else { 0 };
    flags as libc::c_short
}

fn command_time_remaining(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .min(TUN_COMMAND_TIMEOUT)
}

async fn run_command_async_bounded(
    mut command: tokio::process::Command,
    time_limit: Duration,
) -> Result<std::process::Output> {
    command.kill_on_drop(true);
    timeout(time_limit, command.output())
        .await
        .map_err(|_| anyhow::anyhow!("命令在 {time_limit:?} 内未完成，已强制终止"))?
        .context("执行命令失败")
}

fn run_command_sync_bounded(
    mut command: std::process::Command,
    time_limit: Duration,
) -> Result<std::process::Output> {
    use std::process::Stdio;
    use std::time::{Duration as StdDuration, Instant as StdInstant};

    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().context("启动子进程失败")?;
    let deadline = StdInstant::now() + time_limit;
    loop {
        if child.try_wait().context("读取子进程状态失败")?.is_some() {
            return child.wait_with_output().context("收集子进程输出失败");
        }
        if StdInstant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("命令在 {time_limit:?} 内未完成，已强制终止");
        }
        std::thread::sleep(StdDuration::from_millis(10));
    }
}

fn validate_delete_link_output(name: &str, output: &std::process::Output) -> Result<()> {
    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("cannot find device") || lower.contains("does not exist") {
        tracing::debug!("TUN 设备已不存在: {}", name);
        return Ok(());
    }

    anyhow::bail!("删除 TUN 设备失败：{}", stderr.trim())
}

async fn delete_link_with_timeout(name: &str, time_limit: Duration) -> Result<()> {
    if time_limit.is_zero() {
        anyhow::bail!("删除 TUN 设备超过总期限");
    }
    let mut command = tokio::process::Command::new("ip");
    command.args(["link", "delete", name]);
    let output = run_command_async_bounded(command, time_limit)
        .await
        .context("执行 ip link delete 命令失败")?;
    validate_delete_link_output(name, &output)
}

async fn delete_link(name: &str) -> Result<()> {
    delete_link_with_timeout(name, TUN_DELETE_TIMEOUT).await
}

fn delete_link_sync_bounded(name: &str, time_limit: Duration) -> Result<()> {
    let mut command = std::process::Command::new("ip");
    command.args(["link", "delete", name]);
    let output = run_command_sync_bounded(command, time_limit)
        .with_context(|| format!("执行 ip link delete {name} 命令失败"))?;
    validate_delete_link_output(name, &output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn tun_flags_enable_napi_without_tap_only_frag_mode() {
        assert_eq!(tun_ifreq_flags(true, true, true) as u16, 0x5091);
        assert_eq!(tun_ifreq_flags(false, false, false) as u16, 0x1001);
    }

    #[test]
    fn classify_permission_error() {
        let error = classify_create_error("RTNETLINK answers: Operation not permitted", "tun0");
        assert_eq!(error.stage(), NetworkSetupStage::PermissionDenied);
    }

    #[test]
    fn classify_existing_device_error() {
        let error = classify_create_error("ioctl(TUNSETIFF): File exists", "fuckipv6");
        assert_eq!(error.stage(), NetworkSetupStage::TunCreate);
        assert!(error.to_string().contains("File exists"));
    }

    #[test]
    fn existing_tun_conflict_matches_create_errors() {
        assert!(existing_tun_conflict("ioctl(TUNSETIFF): File exists"));
        assert!(existing_tun_conflict(
            "ioctl(TUNSETIFF): Device or resource busy"
        ));
        assert!(!existing_tun_conflict(
            "RTNETLINK answers: Operation not permitted"
        ));
    }

    #[test]
    fn validate_rejects_ipv6_mtu_below_minimum() {
        let err = validate_tun_inputs("tun0", 1279).unwrap_err().to_string();
        assert!(err.contains("1280"));
    }

    #[test]
    fn read_batch_preserves_prefix_on_drain_error() {
        let mut first = [0u8; 64];
        let mut second = [0u8; 64];
        let mut third = [0u8; 64];
        let mut buffers: [&mut [u8]; 3] = [&mut first[..], &mut second[..], &mut third[..]];
        let mut calls = 0;

        let (lengths, error) = collect_read_batch(Ok::<usize, io::Error>(96), &mut buffers, |_| {
            calls += 1;
            match calls {
                1 => Ok(Some(48)),
                2 => Err(io::Error::from_raw_os_error(libc::EIO)),
                _ => panic!("drain must stop after its first error"),
            }
        })
        .expect("a successful first packet must be preserved");

        assert_eq!(lengths, vec![96, 48]);
        assert_eq!(error.expect("drain error").raw_os_error(), Some(libc::EIO));
        assert_eq!(calls, 2);
    }

    #[test]
    fn read_batch_preserves_first_packet_error() {
        let mut buffer = [0u8; 64];
        let mut buffers: [&mut [u8]; 1] = [&mut buffer[..]];

        let result = collect_read_batch(
            Err::<usize, io::Error>(io::Error::other("first read failed")),
            &mut buffers,
            |_| -> std::result::Result<Option<usize>, io::Error> { panic!("drain must not run") },
        );

        assert_eq!(result.unwrap_err().to_string(), "first read failed");
    }

    #[test]
    fn read_batch_stops_on_would_block_or_eof() {
        fn assert_terminal(terminal: Option<usize>) {
            let mut buffer = [0u8; 64];
            let mut buffers: [&mut [u8]; 1] = [&mut buffer[..]];
            let mut calls = 0;

            let (lengths, error) =
                collect_read_batch(Ok::<usize, io::Error>(96), &mut buffers, |_| {
                    calls += 1;
                    Ok(terminal)
                })
                .expect("terminal drain state is not an error");

            assert_eq!(lengths, vec![96]);
            assert!(error.is_none());
            assert_eq!(calls, 1);
        }

        assert_terminal(None);
        assert_terminal(Some(0));
    }

    #[tokio::test]
    async fn post_open_failure_deletes_link_exactly_once() {
        let deletions = AtomicUsize::new(0);
        let setup_result: Result<()> = Err(anyhow::anyhow!("register TUN reader failed"));

        let result = cleanup_after_failed_setup(setup_result, || async {
            deletions.fetch_add(1, Ordering::SeqCst);
        })
        .await;

        assert!(result
            .unwrap_err()
            .to_string()
            .contains("register TUN reader failed"));
        assert_eq!(deletions.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn post_open_success_does_not_delete_link() {
        let deletions = AtomicUsize::new(0);

        let result = cleanup_after_failed_setup(Ok::<_, anyhow::Error>(7), || async {
            deletions.fetch_add(1, Ordering::SeqCst);
        })
        .await;

        assert_eq!(result.unwrap(), 7);
        assert_eq!(deletions.load(Ordering::SeqCst), 0);
    }

    fn test_lifetime() -> Arc<LinkLifetime> {
        Arc::new(LinkLifetime::new(
            "tun-test".to_string(),
            VirtualIps::from_ipv6(Ipv6Addr::LOCALHOST),
        ))
    }

    #[test]
    fn clone_lifetime_defers_delete_until_last_handle() {
        let original = test_lifetime();
        let clone = Arc::clone(&original);
        let deletions = AtomicUsize::new(0);

        assert!(!request_link_close(&original));
        assert!(original.close_requested.load(Ordering::Acquire));
        assert_eq!(deletions.load(Ordering::SeqCst), 0);

        drop(original);
        assert_eq!(Arc::strong_count(&clone), 1);
        assert_eq!(deletions.load(Ordering::SeqCst), 0);
        assert!(!clone.deletion_started.load(Ordering::Acquire));
        if request_link_close(&clone) && DeletionClaim::acquire(&clone.deletion_started).is_some() {
            deletions.fetch_add(1, Ordering::SeqCst);
        }

        assert_eq!(deletions.load(Ordering::SeqCst), 1);
        // The simulated link deletion already claimed the lifetime, so dropping
        // the final handle must not schedule another deletion.
        drop(clone);
        assert_eq!(deletions.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn link_deletion_is_idempotent() {
        let lifetime = test_lifetime();
        let deletions = AtomicUsize::new(0);

        for _ in 0..3 {
            if let Some(claim) = DeletionClaim::acquire(&lifetime.deletion_started) {
                deletions.fetch_add(1, Ordering::SeqCst);
                claim.complete();
            }
        }

        assert_eq!(deletions.load(Ordering::SeqCst), 1);
        drop(lifetime);
        assert_eq!(deletions.load(Ordering::SeqCst), 1);
    }
}
