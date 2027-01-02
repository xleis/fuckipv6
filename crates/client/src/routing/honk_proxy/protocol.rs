//! Minimal binary L4 proxy framing protocol transported over `fuckipv6`'s
//! encrypted virtual LAN (P2P / Relay).

use anyhow::{bail, Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Internal virtual-LAN port for `fuckipv6`'s L4 Exit Proxy service.
/// Bound strictly to the node's virtual LAN IPs (`10.x.x.x` / `fd6f:...`).
pub const EXIT_L4_PROXY_PORT: u16 = 41879;

pub const PROTO_VERSION: u8 = 0x01;
pub const CMD_TCP_CONNECT: u8 = 0x01;
pub const CMD_UDP_RELAY: u8 = 0x02;

pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

pub const STATUS_OK: u8 = 0x00;
pub const STATUS_FAILED: u8 = 0x01;
pub const STATUS_DISABLED: u8 = 0x02;

pub const MAX_UDP_PAYLOAD: usize = 65507;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Socket(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            Self::Socket(addr) => addr.port(),
            Self::Domain(_, port) => *port,
        }
    }
}

fn encode_target_addr(buf: &mut Vec<u8>, target: &TargetAddr) -> Result<()> {
    match target {
        TargetAddr::Socket(SocketAddr::V4(v4)) => {
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Socket(SocketAddr::V6(v6)) => {
            buf.push(ATYP_IPV6);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                bail!("invalid domain length: {}", bytes.len());
            }
            buf.push(ATYP_DOMAIN);
            buf.push(bytes.len() as u8);
            buf.extend_from_slice(bytes);
            buf.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

pub async fn write_target_addr<W: AsyncWrite + Unpin>(
    writer: &mut W,
    target: &TargetAddr,
) -> Result<()> {
    let mut buf = Vec::with_capacity(24);
    encode_target_addr(&mut buf, target)?;
    writer.write_all(&buf).await?;
    Ok(())
}

pub async fn read_target_addr<R: AsyncRead + Unpin>(reader: &mut R) -> Result<TargetAddr> {
    let atyp = reader.read_u8().await.context("read atyp")?;
    match atyp {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            let port = reader.read_u16().await?;
            Ok(TargetAddr::Socket(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(octets)),
                port,
            )))
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            let port = reader.read_u16().await?;
            Ok(TargetAddr::Socket(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                port,
            )))
        }
        ATYP_DOMAIN => {
            let len = reader.read_u8().await? as usize;
            if len == 0 {
                bail!("empty domain");
            }
            let mut host = vec![0u8; len];
            reader.read_exact(&mut host).await?;
            let host = String::from_utf8(host).context("invalid utf-8 domain")?;
            let port = reader.read_u16().await?;
            Ok(TargetAddr::Domain(host, port))
        }
        other => bail!("unsupported atyp: {other}"),
    }
}

pub async fn write_tcp_connect_req<W: AsyncWrite + Unpin>(
    writer: &mut W,
    target: &TargetAddr,
) -> Result<()> {
    let mut buf = Vec::with_capacity(32);
    buf.push(PROTO_VERSION);
    buf.push(CMD_TCP_CONNECT);
    encode_target_addr(&mut buf, target)?;
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn write_udp_relay_req<W: AsyncWrite + Unpin>(writer: &mut W) -> Result<()> {
    writer.write_all(&[PROTO_VERSION, CMD_UDP_RELAY]).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn write_status_reply<W: AsyncWrite + Unpin>(writer: &mut W, status: u8) -> Result<()> {
    writer.write_all(&[PROTO_VERSION, status]).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_status_reply<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u8> {
    let mut header = [0u8; 2];
    reader.read_exact(&mut header).await?;
    if header[0] != PROTO_VERSION {
        bail!("unexpected proxy protocol version: {}", header[0]);
    }
    Ok(header[1])
}

/// Write one framed UDP datagram over a `CMD_UDP_RELAY` stream in a single
/// contiguous write: `[target_addr][payload_len:u16be][payload]`.
pub async fn write_udp_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    addr: SocketAddr,
    payload: &[u8],
) -> Result<()> {
    if payload.len() > MAX_UDP_PAYLOAD {
        bail!("udp payload too large: {}", payload.len());
    }
    let header_cap = match addr {
        SocketAddr::V4(_) => 1 + 4 + 2 + 2,
        SocketAddr::V6(_) => 1 + 16 + 2 + 2,
    };
    let mut buf = Vec::with_capacity(header_cap + payload.len());
    encode_target_addr(&mut buf, &TargetAddr::Socket(addr))?;
    buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    buf.extend_from_slice(payload);
    writer.write_all(&buf).await?;
    Ok(())
}

/// Read one framed UDP datagram from a `CMD_UDP_RELAY` stream.
pub async fn read_udp_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(SocketAddr, Vec<u8>)> {
    let target = read_target_addr(reader).await?;
    let addr = match target {
        TargetAddr::Socket(addr) => addr,
        TargetAddr::Domain(_, _) => bail!("udp frame must carry socket address"),
    };
    let len = reader.read_u16().await? as usize;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok((addr, payload))
}
