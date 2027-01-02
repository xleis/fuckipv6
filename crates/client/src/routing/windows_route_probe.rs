//! Windows Exit data-path probe: temporary host routes on the TUN interface
//! steer a DNS + TCP/TLS probe through the tunnel (Windows has no SO_MARK).

use anyhow::{anyhow, bail, Context, Result};
use rustls::pki_types::ServerName;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use super::windows_route::{
    add_route, delete_route, family_of_address, host_network, route_table_entries, WindowsRoute,
    ROUTE_METRIC_TUN,
};

struct ProbeTarget {
    host: &'static str,
    dns_v4: Ipv4Addr,
    dns_v6: &'static str,
}

const PROBE_TARGETS: &[ProbeTarget] = &[
    ProbeTarget {
        host: "www.youtube.com",
        dns_v4: Ipv4Addr::new(1, 1, 1, 1),
        dns_v6: "2606:4700:4700::1111",
    },
    ProbeTarget {
        host: "www.cloudflare.com",
        dns_v4: Ipv4Addr::new(8, 8, 8, 8),
        dns_v6: "2001:4860:4860::8888",
    },
    ProbeTarget {
        host: "www.baidu.com",
        dns_v4: Ipv4Addr::new(223, 5, 5, 5),
        dns_v6: "2400:3200::1",
    },
];
const PROBE_PORT: u16 = 443;
const DNS_TIMEOUT: Duration = Duration::from_millis(2_500);
const TCP_TIMEOUT: Duration = Duration::from_millis(2_500);
const TLS_TIMEOUT: Duration = Duration::from_millis(3_500);
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_CLASS_IN: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbeFamily {
    V4,
    V6,
}

impl ProbeFamily {
    fn dns_server(self, target: &ProbeTarget) -> SocketAddr {
        match self {
            Self::V4 => SocketAddr::new(IpAddr::V4(target.dns_v4), 53),
            Self::V6 => SocketAddr::new(
                IpAddr::V6(target.dns_v6.parse().expect("valid DNS IPv6")),
                53,
            ),
        }
    }

    fn any_bind(self) -> SocketAddr {
        match self {
            Self::V4 => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            Self::V6 => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        }
    }

    fn query_type(self) -> u16 {
        match self {
            Self::V4 => DNS_TYPE_A,
            Self::V6 => DNS_TYPE_AAAA,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExitPathProbeReport {
    pub(crate) ipv4: bool,
    pub(crate) ipv6: bool,
}

impl ExitPathProbeReport {
    pub(crate) fn has_usable_family(self) -> bool {
        self.ipv4 || self.ipv6
    }
}

/// Resolve and establish a verified TLS connection to YouTube with temporary
/// host routes that force the probe traffic through the TUN interface.
pub(crate) async fn probe_exit_path(
    families: &[ProbeFamily],
    interface_luid: u64,
    interface_index: u32,
) -> Result<ExitPathProbeReport> {
    let probe_v4 = families.contains(&ProbeFamily::V4);
    let probe_v6 = families.contains(&ProbeFamily::V6);
    if !probe_v4 && !probe_v6 {
        bail!("Exit 数据路径探针没有被选中的地址族");
    }

    let result = match (probe_v4, probe_v6) {
        (true, true) => {
            let v4 = probe_family(ProbeFamily::V4, interface_luid, interface_index).await;
            let v6 = probe_family(ProbeFamily::V6, interface_luid, interface_index).await;
            if let (Err(v4_error), Err(v6_error)) = (&v4, &v6) {
                bail!(
                    "IPv4 Exit 数据路径探针失败: {v4_error:#}; IPv6 Exit 数据路径探针失败: {v6_error:#}"
                );
            }
            if let Err(error) = &v4 {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "IPv4 Exit 数据路径探针失败，将仅启用已验证的地址族"
                );
            }
            if let Err(error) = &v6 {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "IPv6 Exit 数据路径探针失败，将仅启用已验证的地址族"
                );
            }
            ExitPathProbeReport {
                ipv4: v4.is_ok(),
                ipv6: v6.is_ok(),
            }
        }
        (true, false) => {
            probe_family(ProbeFamily::V4, interface_luid, interface_index)
                .await
                .context("IPv4 Exit 数据路径探针失败")?;
            ExitPathProbeReport {
                ipv4: true,
                ipv6: false,
            }
        }
        (false, true) => {
            probe_family(ProbeFamily::V6, interface_luid, interface_index)
                .await
                .context("IPv6 Exit 数据路径探针失败")?;
            ExitPathProbeReport {
                ipv4: false,
                ipv6: true,
            }
        }
        (false, false) => unreachable!("empty family set rejected above"),
    };
    Ok(result)
}

async fn probe_family(
    family: ProbeFamily,
    interface_luid: u64,
    interface_index: u32,
) -> Result<()> {
    let mut last_error = None;
    for target in PROBE_TARGETS {
        match probe_family_target(family, interface_luid, interface_index, target).await {
            Ok(()) => return Ok(()),
            Err(error) => {
                tracing::debug!(
                    ?family,
                    host = target.host,
                    error = %format!("{error:#}"),
                    "Windows Exit 数据路径探针候选失败，尝试下一个候选目标"
                );
                last_error = Some(error);
            }
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("Windows Exit 数据路径探针无可用候选")))
}

async fn probe_family_target(
    family: ProbeFamily,
    interface_luid: u64,
    interface_index: u32,
    target: &ProbeTarget,
) -> Result<()> {
    let mut routes = ProbeRoutes::new(interface_luid, interface_index);
    routes.ensure(family.dns_server(target).ip())?;
    let address = query_target_address(family, target).await?;
    routes.ensure(address)?;

    let probe = async {
        let destination = SocketAddr::new(address, PROBE_PORT);
        let tcp = timeout(TCP_TIMEOUT, TcpStream::connect(destination))
            .await
            .with_context(|| format!("经 Windows TUN 连接 {destination} 超时"))?
            .with_context(|| format!("经 Windows TUN 无法连接 {destination}"))?;
        let connector = youtube_tls_connector()?;
        let server_name = ServerName::try_from(target.host)
            .with_context(|| format!("探针 TLS SNI 无效: {}", target.host))?
            .to_owned();
        timeout(TLS_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .with_context(|| format!("经 Windows TUN 与 {} 完成 TLS 握手超时", target.host))?
            .with_context(|| format!("经 Windows TUN 与 {} TLS 握手或证书校验失败", target.host))?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    let cleanup = routes.cleanup();
    match (probe, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(error)) => Err(error),
        (Err(error), Err(cleanup_error)) => Err(anyhow!("{error:#}; 另外 {cleanup_error:#}")),
    }
}

/// Temporary host routes that pin one probe address to the TUN interface.
struct ProbeRoutes {
    interface_luid: u64,
    interface_index: u32,
    owned: Vec<WindowsRoute>,
}

impl ProbeRoutes {
    fn new(interface_luid: u64, interface_index: u32) -> Self {
        Self {
            interface_luid,
            interface_index,
            owned: Vec::new(),
        }
    }

    fn ensure(&mut self, address: IpAddr) -> Result<()> {
        let destination = host_network(address)?;
        let rows = route_table_entries(family_of_address(&address))?;
        if let Some(existing) = rows.iter().find(|row| row.destination == destination) {
            if existing.interface_luid == self.interface_luid {
                return Ok(());
            }
            bail!("探针地址 {destination} 已有其它接口的精确路由，无法强制经 TUN 验证");
        }
        let route = WindowsRoute::direct(
            destination,
            self.interface_luid,
            self.interface_index,
            ROUTE_METRIC_TUN,
        );
        if add_route(&route)? {
            self.owned.push(route);
        }
        Ok(())
    }

    fn cleanup(&mut self) -> Result<()> {
        let mut failures = Vec::new();
        let routes = std::mem::take(&mut self.owned);
        for route in routes {
            if let Err(error) = delete_route(&route) {
                failures.push(format!("{}: {error:#}", route.describe()));
                self.owned.push(route);
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(anyhow!(
                "清理 Exit 探针临时路由失败: {}",
                failures.join("; ")
            ))
        }
    }
}

impl Drop for ProbeRoutes {
    fn drop(&mut self) {
        for route in self.owned.drain(..) {
            if let Err(error) = delete_route(&route) {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    route = %route.describe(),
                    "Drop 清理 Exit 探针临时路由失败"
                );
            }
        }
    }
}

async fn query_target_address(family: ProbeFamily, target: &ProbeTarget) -> Result<IpAddr> {
    let (transaction_id, query) = build_dns_query(family, target.host)?;
    let socket = UdpSocket::bind(family.any_bind())
        .await
        .with_context(|| format!("无法绑定 {family:?} Exit DNS 探针 socket"))?;
    socket
        .connect(family.dns_server(target))
        .await
        .context("无法连接 Exit DNS 探针目标")?;

    timeout(DNS_TIMEOUT, socket.send(&query))
        .await
        .with_context(|| format!("经 Exit 发送 {family:?} DNS 查询超时"))?
        .context("经 Exit 发送 DNS 查询失败")?;

    let mut response = [0u8; 2_048];
    let len = timeout(DNS_TIMEOUT, socket.recv(&mut response))
        .await
        .with_context(|| format!("经 Exit 等待 {family:?} DNS 响应超时"))?
        .context("经 Exit 接收 DNS 响应失败")?;
    parse_dns_address(&response[..len], transaction_id, family.query_type())
        .with_context(|| format!("经 Exit 的 {family:?} DNS 响应无效"))
}

fn build_dns_query(family: ProbeFamily, host: &str) -> Result<([u8; 2], Vec<u8>)> {
    let mut transaction_id = [0u8; 2];
    getrandom::fill(&mut transaction_id).context("无法生成 Exit DNS 事务 ID")?;
    let mut query = Vec::with_capacity(64);
    query.extend_from_slice(&transaction_id);
    query.extend_from_slice(&[0x01, 0x00]);
    query.extend_from_slice(&1u16.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("探针域名标签无效");
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&family.query_type().to_be_bytes());
    query.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Ok((transaction_id, query))
}

fn parse_dns_address(packet: &[u8], transaction_id: [u8; 2], query_type: u16) -> Result<IpAddr> {
    if packet.len() < 12 {
        bail!("DNS 响应头不完整");
    }
    if packet[0..2] != transaction_id {
        bail!("DNS 事务 ID 不匹配");
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        bail!("DNS 响应缺少响应标志");
    }
    if flags & 0x000f != 0 {
        bail!("DNS 响应返回错误码 {}", flags & 0x000f);
    }
    if flags & 0x0200 != 0 {
        bail!("DNS 响应被截断");
    }

    let question_count = u16::from_be_bytes([packet[4], packet[5]]);
    let answer_count = u16::from_be_bytes([packet[6], packet[7]]);
    let mut offset = 12usize;
    for _ in 0..question_count {
        skip_dns_name(packet, &mut offset)?;
        if packet.len().saturating_sub(offset) < 4 {
            bail!("DNS 问题区不完整");
        }
        offset += 4;
    }

    for _ in 0..answer_count {
        skip_dns_name(packet, &mut offset)?;
        if packet.len().saturating_sub(offset) < 10 {
            bail!("DNS 答案区不完整");
        }
        let record_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let record_class = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let data_len = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        let end = offset
            .checked_add(data_len)
            .filter(|end| *end <= packet.len())
            .context("DNS 答案数据长度越界")?;
        if record_type == query_type && record_class == DNS_CLASS_IN {
            let data = &packet[offset..end];
            return match (query_type, data.len()) {
                (DNS_TYPE_A, 4) => Ok(IpAddr::V4(Ipv4Addr::new(
                    data[0], data[1], data[2], data[3],
                ))),
                (DNS_TYPE_AAAA, 16) => {
                    let octets: [u8; 16] = data
                        .try_into()
                        .expect("IPv6 DNS data length checked immediately above");
                    Ok(IpAddr::V6(Ipv6Addr::from(octets)))
                }
                _ => bail!("DNS 地址记录长度无效"),
            };
        }
        offset = end;
    }
    bail!("DNS 响应中没有请求类型的地址记录")
}

fn skip_dns_name(packet: &[u8], offset: &mut usize) -> Result<()> {
    let mut cursor = *offset;
    let mut labels = 0usize;
    loop {
        let length = *packet.get(cursor).context("DNS 名称越过响应边界")?;
        if length & 0xc0 == 0xc0 {
            packet.get(cursor + 1).context("DNS 压缩指针不完整")?;
            *offset = cursor + 2;
            return Ok(());
        }
        if length & 0xc0 != 0 {
            bail!("DNS 名称使用了未知标签编码");
        }
        cursor += 1;
        if length == 0 {
            *offset = cursor;
            return Ok(());
        }
        let end = cursor
            .checked_add(length as usize)
            .filter(|end| *end <= packet.len())
            .context("DNS 名称标签越过响应边界")?;
        cursor = end;
        labels += 1;
        if labels > 127 {
            bail!("DNS 名称标签过多");
        }
    }
}

fn youtube_tls_connector() -> Result<TlsConnector> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("无法启用 YouTube 探针默认 TLS 版本")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}
