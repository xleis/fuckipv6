use anyhow::{anyhow, bail, Context, Result};
use fuckipv6_common::VirtualIps;
use ipnet::Ipv4Net;
use std::ffi::CStr;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use tokio::io::unix::AsyncFd;
use tokio::process::Command;

const UTUN_HEADER_LEN: usize = 4;

#[derive(Clone)]
pub struct MacosTun {
    device: Option<Arc<AsyncFd<std::fs::File>>>,
    name: String,
}

impl MacosTun {
    pub async fn create_dual_stack(
        name: &str,
        virtual_ips: &VirtualIps,
        ipv4_prefix: u8,
        ipv6_prefix: u8,
        mtu: u16,
    ) -> Result<Self> {
        // A logical network name is not necessarily a Darwin interface name.
        // Only explicit utunN requests select a unit. Zero lets Darwin allocate one.
        let unit = utun_unit(name)?;
        let (device, name) =
            open_utun(unit).context("创建 macOS utun 失败，请确认系统服务已启动")?;
        run("/sbin/ifconfig", &[&name, "mtu", &mtu.to_string(), "up"]).await?;
        if let Some(ip) = virtual_ips.ipv4 {
            let net = Ipv4Net::new(ip, ipv4_prefix)?;
            let address = ip.to_string();
            run(
                "/sbin/ifconfig",
                &[
                    &name,
                    "inet",
                    &address,
                    &address,
                    "netmask",
                    &net.netmask().to_string(),
                    "alias",
                ],
            )
            .await?;
            // Darwin's IPv4 point-to-point address supplies a host route. Add
            // the connected subnet explicitly when it spans other hosts.
            if ipv4_prefix < 32 {
                run(
                    "/sbin/route",
                    &[
                        "-n",
                        "add",
                        "-inet",
                        "-net",
                        &net.trunc().to_string(),
                        "-interface",
                        &name,
                    ],
                )
                .await?;
            }
        }
        if let Some(ip) = virtual_ips.ipv6 {
            run(
                "/sbin/ifconfig",
                &[
                    &name,
                    "inet6",
                    &ip.to_string(),
                    "prefixlen",
                    &ipv6_prefix.to_string(),
                    "alias",
                ],
            )
            .await?;
        }
        Ok(Self {
            device: Some(Arc::new(AsyncFd::new(device)?)),
            name,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let device = self.device.as_ref().context("utun 已关闭")?;
        let mut frame = vec![0; buf.len() + UTUN_HEADER_LEN];
        let size = loop {
            let mut ready = device.readable().await?;
            if let Ok(result) = ready.try_io(|device| device.get_ref().read(&mut frame)) {
                break result?;
            }
        };
        let packet = strip_utun_header(&frame[..size])?;
        buf[..packet.len()].copy_from_slice(packet);
        Ok(packet.len())
    }

    pub async fn write(&mut self, packet: &[u8]) -> Result<()> {
        let device = self.device.as_ref().context("utun 已关闭")?;
        let frame = add_utun_header(packet)?;
        loop {
            let mut ready = device.writable().await?;
            if let Ok(result) = ready.try_io(|device| device.get_ref().write(&frame)) {
                if result? != frame.len() {
                    bail!("utun did not accept a complete packet");
                }
                return Ok(());
            }
        }
    }

    pub async fn delete(&mut self) -> Result<()> {
        // Darwin removes interface addresses and routes when the last socket
        // handle closes. The runtime cancels the async reader and writer first.
        self.device.take();
        Ok(())
    }
}

fn utun_unit(name: &str) -> Result<u32> {
    let Some(index) = name.strip_prefix("utun") else {
        return Ok(0);
    };
    index
        .parse::<u32>()
        .ok()
        .and_then(|index| index.checked_add(1))
        .ok_or_else(|| anyhow!("无效的 macOS utun 接口名称: {name}"))
}

fn open_utun(unit: u32) -> io::Result<(std::fs::File, String)> {
    // SAFETY: all socket calls use initialized Darwin ABI structures and their
    // sizes. The descriptor is closed by OwnedFd on every error path.
    unsafe {
        let fd = libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let device = OwnedFd::from_raw_fd(fd);
        let fd = device.as_raw_fd();
        if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0
            || libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) < 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut info: libc::ctl_info = std::mem::zeroed();
        for (byte, slot) in b"com.apple.net.utun_control".iter().zip(&mut info.ctl_name) {
            *slot = *byte as libc::c_char;
        }
        if libc::ioctl(fd, libc::CTLIOCGINFO, &mut info) < 0 {
            return Err(io::Error::last_os_error());
        }
        let addr = libc::sockaddr_ctl {
            sc_len: std::mem::size_of::<libc::sockaddr_ctl>() as u8,
            sc_family: libc::AF_SYSTEM as u8,
            ss_sysaddr: libc::AF_SYS_CONTROL as u16,
            sc_id: info.ctl_id,
            sc_unit: unit,
            sc_reserved: [0; 5],
        };
        if libc::connect(fd, std::ptr::from_ref(&addr).cast(), addr.sc_len.into()) < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut name = [0u8; libc::IFNAMSIZ];
        let mut len = name.len() as libc::socklen_t;
        if libc::getsockopt(
            fd,
            libc::SYSPROTO_CONTROL,
            libc::UTUN_OPT_IFNAME,
            name.as_mut_ptr().cast(),
            &mut len,
        ) < 0
        {
            return Err(io::Error::last_os_error());
        }
        let name = CStr::from_bytes_until_nul(&name).map_err(io::Error::other)?;
        Ok((device.into(), name.to_string_lossy().into_owned()))
    }
}

async fn run(program: &str, args: &[&str]) -> Result<()> {
    let output = Command::new(program)
        .args(args)
        .kill_on_drop(true)
        .output()
        .await?;
    if !output.status.success() {
        bail!(
            "{program} 执行失败: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

fn packet_family(packet: &[u8]) -> Result<i32> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => Ok(libc::AF_INET),
        Some(6) => Ok(libc::AF_INET6),
        _ => bail!("utun packets must be IPv4 or IPv6"),
    }
}

fn strip_utun_header(frame: &[u8]) -> Result<&[u8]> {
    let (header, packet) = frame
        .split_at_checked(UTUN_HEADER_LEN)
        .context("utun frame has no packet header")?;
    if header != packet_family(packet)?.to_be_bytes() {
        bail!("utun frame address family does not match its packet");
    }
    Ok(packet)
}

fn add_utun_header(packet: &[u8]) -> Result<Vec<u8>> {
    let mut frame = Vec::with_capacity(packet.len() + UTUN_HEADER_LEN);
    frame.extend_from_slice(&packet_family(packet)?.to_be_bytes());
    frame.extend_from_slice(packet);
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_automatic_or_explicit_utun_units() -> Result<()> {
        assert_eq!(utun_unit("fuckipv6")?, 0);
        assert_eq!(utun_unit("fk-home")?, 0);
        assert_eq!(utun_unit("utun0")?, 1);
        assert_eq!(utun_unit("utun42")?, 43);
        assert!(utun_unit("utunx").is_err());
        assert!(utun_unit("utun4294967295").is_err());
        Ok(())
    }

    #[test]
    fn frames_ipv4_and_ipv6_packets() -> Result<()> {
        for (version, family) in [(0x45, libc::AF_INET), (0x60, libc::AF_INET6)] {
            let packet = [version, 0, 0, 0];
            let frame = add_utun_header(&packet)?;
            assert_eq!(&frame[..UTUN_HEADER_LEN], &family.to_be_bytes());
            assert_eq!(strip_utun_header(&frame)?, packet);
        }
        assert!(add_utun_header(&[0]).is_err());
        assert!(strip_utun_header(&[0, 0, 0, libc::AF_INET as u8, 0x60]).is_err());
        Ok(())
    }
}
