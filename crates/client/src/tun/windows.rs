use anyhow::{Context, Result};
use std::net::IpAddr;
use std::sync::Arc;
use wintun::Session;

#[derive(Clone)]
pub struct WindowsTun {
    link: Arc<WindowsTunLink>,
}

// Blocking reads own only the session. When the last TUN handle drops, it can
// still signal shutdown and release a reader waiting with no traffic.
struct WindowsTunLink {
    session: Arc<Session>,
    name: String,
    addresses: std::sync::Mutex<Vec<IpAddr>>,
}

impl WindowsTunLink {
    fn delete(&self) -> Result<()> {
        let mut addresses = self
            .addresses
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let shutdown = self.session.shutdown().context("无法停止 Wintun 接收");
        let mut cleanup_error = None;
        addresses.retain(|address| {
            if let Err(error) = ip_helper::delete_address(&self.name, *address) {
                tracing::warn!(%error, %address, "无法删除 Wintun 地址");
                cleanup_error.get_or_insert(error);
                true
            } else {
                false
            }
        });
        shutdown.and(cleanup_error.map_or(Ok(()), Err))
    }
}

impl Drop for WindowsTunLink {
    fn drop(&mut self) {
        if let Err(error) = self.delete() {
            tracing::warn!(%error, name = %self.name, "Wintun 清理失败");
        }
    }
}

impl WindowsTun {
    pub async fn create_dual_stack(
        name: &str,
        virtual_ips: &fuckipv6_common::VirtualIps,
        ipv4_prefix: u8,
        ipv6_prefix: u8,
        mtu: u16,
    ) -> Result<Self> {
        if !is_elevated() {
            anyhow::bail!("需要管理员权限才能创建 Wintun 设备。请安装并启动系统服务。");
        }
        let wintun = load_wintun().context("无法加载 Wintun 驱动")?;
        // A crashed service may leave the adapter registered. Reuse that
        // adapter instead of creating a second same-named interface.
        let adapter = match wintun::Adapter::open(&wintun, name) {
            Ok(adapter) => adapter,
            Err(_) => wintun::Adapter::create(&wintun, name, "fuckipv6", None)
                .context("无法创建 Wintun 适配器")?,
        };
        ip_helper::set_mtu(name, mtu)?;

        let requested = virtual_ips
            .ipv4
            .map(|ip| (IpAddr::V4(ip), ipv4_prefix))
            .into_iter()
            .chain(virtual_ips.ipv6.map(|ip| (IpAddr::V6(ip), ipv6_prefix)))
            .collect::<Vec<_>>();
        let session = adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .context("无法启动 Wintun 会话")?;
        let mut link = WindowsTunLink {
            session: Arc::new(session),
            name: name.to_string(),
            addresses: std::sync::Mutex::new(Vec::with_capacity(requested.len())),
        };
        for (ip, prefix) in requested {
            ip_helper::configure_address(name, ip, prefix)?;
            link.addresses
                .get_mut()
                .unwrap_or_else(|error| error.into_inner())
                .push(ip);
        }
        Ok(Self {
            link: Arc::new(link),
        })
    }

    pub fn name(&self) -> &str {
        &self.link.name
    }

    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let session = self.link.session.clone();
        let len = buf.len();

        let (size, data) = tokio::task::spawn_blocking(move || -> Result<(usize, Vec<u8>)> {
            let packet = session
                .receive_blocking()
                .context("从 WinTun 读取数据失败")?;

            let packet_bytes = packet.bytes();
            if packet_bytes.len() > len {
                tracing::warn!(
                    packet_len = packet_bytes.len(),
                    buf_len = len,
                    "WinTun 收到超过接收缓冲区上限的数据包，已丢弃避免截断损坏"
                );
                return Ok((0, Vec::new()));
            }
            let size = packet_bytes.len();
            Ok((size, packet_bytes.to_vec()))
        })
        .await
        .context("WinTun read blocking task failed to join")??;

        buf[..size].copy_from_slice(&data[..size]);
        Ok(size)
    }

    pub async fn write(&mut self, packet_data: &[u8]) -> Result<()> {
        if packet_data.is_empty() {
            return Ok(());
        }
        let packet_len = u16::try_from(packet_data.len())
            .map_err(|_| anyhow::anyhow!("WinTun 数据包长度超限: {} bytes", packet_data.len()))?;
        let session = self.link.session.clone();
        let data = packet_data.to_vec();

        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut packet = session
                .allocate_send_packet(packet_len)
                .context("分配 WinTun 发送缓冲区失败")?;

            packet.bytes_mut().copy_from_slice(&data);
            session.send_packet(packet);
            Ok(())
        })
        .await
        .context("WinTun write blocking task failed to join")?
    }

    pub async fn delete(&mut self) -> Result<()> {
        self.link.delete()
    }
}

/// Load the embedded Wintun DLL from a protected versioned cache.
fn load_wintun() -> Result<wintun::Wintun> {
    use crate::service::windows_service_storage::{known_folder, prepare_private_directory};
    use std::io::{Read, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    use windows_sys::Win32::System::LibraryLoader::LOAD_LIBRARY_SEARCH_SYSTEM32;
    use windows_sys::Win32::UI::Shell::FOLDERID_ProgramData;

    #[cfg(target_arch = "x86_64")]
    const WINTUN_DLL_BYTES: &[u8] = include_bytes!("embedded/wintun_amd64.dll");
    #[cfg(target_arch = "aarch64")]
    const WINTUN_DLL_BYTES: &[u8] = include_bytes!("embedded/wintun_arm64.dll");
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    const WINTUN_DLL_BYTES: &[u8] = &[];

    if WINTUN_DLL_BYTES.is_empty() {
        anyhow::bail!("当前 Windows 架构没有内嵌 Wintun 驱动");
    }
    let directory = known_folder(&FOLDERID_ProgramData)?.join("fuckipv6-wintun");
    prepare_private_directory(&directory)?;
    let path = directory.join(format!("wintun-{}.dll", blake3::hash(WINTUN_DLL_BYTES)));
    if !path.exists() {
        let mut file = tempfile::NamedTempFile::new_in(&directory)?;
        file.write_all(WINTUN_DLL_BYTES)?;
        file.as_file().sync_all()?;
        if let Err(error) = file.persist_noclobber(&path) {
            if error.error.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(error.error).context("无法安装内嵌 Wintun 驱动");
            }
        }
    }
    // Close the writer before loading. Hold a read-only handle that denies
    // replacement until the loader has mapped the verified image.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&path)?;
    let mut contents = Vec::new();
    (&file)
        .take(WINTUN_DLL_BYTES.len() as u64 + 1)
        .read_to_end(&mut contents)?;
    if contents != WINTUN_DLL_BYTES {
        anyhow::bail!("内嵌 Wintun 驱动校验失败: {}", path.display());
    }
    // SAFETY: the open file holds the bundled bytes and disallows writes/deletes
    // through other handles. Dependency resolution is limited to System32.
    let library = unsafe {
        libloading::os::windows::Library::load_with_flags(&path, LOAD_LIBRARY_SEARCH_SYSTEM32)?
    };
    Ok(unsafe { wintun::load_from_library(libloading::Library::from(library))? })
}

mod ip_helper {
    use anyhow::{bail, Result};
    use std::net::IpAddr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    fn name_to_luid(
        name: &str,
    ) -> Result<windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH> {
        let wide: Vec<u16> = std::ffi::OsStr::new(name)
            .encode_wide()
            .chain([0])
            .collect();
        let mut luid = unsafe { std::mem::zeroed() };
        let ret = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) };
        if ret != NO_ERROR {
            bail!("无法获取网卡 {name} 的 LUID (错误码: {ret})");
        }
        Ok(luid)
    }

    fn address_row(name: &str, ip: IpAddr) -> Result<MIB_UNICASTIPADDRESS_ROW> {
        let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceLuid = name_to_luid(name)?;
        match ip {
            IpAddr::V4(ip) => {
                row.Address.si_family = AF_INET;
                row.Address.Ipv4.sin_family = AF_INET;
                row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
            }
            IpAddr::V6(ip) => {
                row.Address.si_family = AF_INET6;
                row.Address.Ipv6.sin6_family = AF_INET6;
                row.Address.Ipv6.sin6_addr.u.Byte = ip.octets();
            }
        }
        Ok(row)
    }

    pub fn set_mtu(name: &str, mtu: u16) -> Result<()> {
        let luid = name_to_luid(name)?;
        let mut applied = 0usize;
        for family in [AF_INET, AF_INET6] {
            let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
            let mut ret = ERROR_NOT_FOUND;
            // 适配器刚创建时 IP 接口可能尚未就绪，GetIpInterfaceEntry 会短暂
            // 返回 ERROR_NOT_FOUND，稍候重试即可。
            let attempts = if family == AF_INET6 && applied > 0 { 3 } else { 10 };
            for _ in 0..attempts {
                row = unsafe { std::mem::zeroed() };
                unsafe { InitializeIpInterfaceEntry(&mut row) };
                row.Family = family;
                row.InterfaceLuid = luid;
                ret = unsafe { GetIpInterfaceEntry(&mut row) };
                if ret != ERROR_NOT_FOUND {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            if ret != NO_ERROR {
                if family == AF_INET6 && applied > 0 {
                    tracing::debug!(
                        name,
                        code = ret,
                        "Wintun IPv6 接口不可用（主机可能已禁用 IPv6），跳过 IPv6 MTU 设置"
                    );
                    continue;
                }
                bail!("读取 Wintun IP 接口失败 (family {family}, 错误码: {ret})");
            }
            // IPv4 的合法范围只有 0..=32，而 Windows 对部分 Wintun 接口返回
            // IPv6 大小的 64 位站点前缀长度；不归零会令 SetIpInterfaceEntry
            // 直接返回 ERROR_INVALID_PARAMETER (87)。
            row.SitePrefixLength = 0;
            applied += 1;
            row.NlMtu = u32::from(mtu);
            ret = unsafe { SetIpInterfaceEntry(&mut row) };
            if ret != NO_ERROR {
                bail!("设置 Wintun MTU {mtu} 失败 (family {family}, 错误码: {ret})");
            }
        }
        Ok(())
    }

    pub fn configure_address(name: &str, ip: IpAddr, prefix: u8) -> Result<()> {
        let mut row = address_row(name, ip)?;
        row.OnLinkPrefixLength = prefix;
        let ret = unsafe { CreateUnicastIpAddressEntry(&row) };
        if ret != NO_ERROR && ret != windows_sys::Win32::Foundation::ERROR_OBJECT_ALREADY_EXISTS {
            bail!("添加 Wintun 地址 {ip}/{prefix} 失败 (错误码: {ret})");
        }
        Ok(())
    }

    pub fn delete_address(name: &str, ip: IpAddr) -> Result<()> {
        let row = address_row(name, ip)?;
        let ret = unsafe { DeleteUnicastIpAddressEntry(&row) };
        if ret != NO_ERROR && ret != ERROR_NOT_FOUND && ret != ERROR_FILE_NOT_FOUND {
            bail!("删除 Wintun 地址 {ip} 失败 (错误码: {ret})");
        }
        Ok(())
    }
}

/// 检查是否以管理员权限运行
#[cfg(windows)]
pub(super) fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut size = 0;

        let result = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        );

        windows_sys::Win32::Foundation::CloseHandle(token);

        result != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
fn is_elevated() -> bool {
    false
}
