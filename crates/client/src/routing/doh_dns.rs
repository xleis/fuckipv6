//! DoH DNS 代理的跨平台共享核心（DNS 报文转发、上游解析、监听地址解析）。
//!
//! 平台相关的接管与恢复逻辑位于子模块：
//! - Linux: `resolvectl` + `/etc/resolv.conf` / `nsswitch.conf` 接管
//! - Windows: NRPT 策略（直接写 DnsPolicyConfig 注册表）接管

use anyhow::{bail, Context, Result};
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::Instant;

const DEFAULT_LISTEN_ADDR: &str = "127.0.0.2:53";
const DEFAULT_UPSTREAMS: &str = "https://1.1.1.1/dns-query,https://8.8.8.8/dns-query";
const DNS_MESSAGE_LIMIT: usize = 65_535;
const DNS_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

fn remaining_before(deadline: Instant) -> Option<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    (!remaining.is_zero()).then_some(remaining)
}

fn finish_shutdown(mut failures: Vec<String>) -> Result<()> {
    if failures.is_empty() {
        Ok(())
    } else {
        failures.sort();
        failures.dedup();
        anyhow::bail!("{}", failures.join("; "))
    }
}

fn listen_addr_from_env() -> Result<SocketAddr> {
    let raw =
        std::env::var("FUCKIPV6_DNS_LISTEN").unwrap_or_else(|_| DEFAULT_LISTEN_ADDR.to_string());
    let address: SocketAddr = raw
        .parse()
        .with_context(|| format!("FUCKIPV6_DNS_LISTEN 不是有效地址: {raw}"))?;
    if !address.ip().is_loopback() {
        bail!("FUCKIPV6_DNS_LISTEN 必须监听回环地址，拒绝对外提供 DNS 代理");
    }
    if address.port() != 53 {
        bail!("FUCKIPV6_DNS_LISTEN 必须使用 53 端口，resolv.conf 不支持指定端口");
    }
    Ok(address)
}

fn upstreams_from_env() -> Result<Vec<String>> {
    let raw =
        std::env::var("FUCKIPV6_DOH_UPSTREAMS").unwrap_or_else(|_| DEFAULT_UPSTREAMS.to_string());
    let upstreams = raw
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>();
    if upstreams.is_empty() {
        bail!("FUCKIPV6_DOH_UPSTREAMS 不能为空");
    }
    for upstream in &upstreams {
        let url = reqwest::Url::parse(upstream)
            .with_context(|| format!("无效的 DoH 上游地址: {upstream}"))?;
        if url.scheme() != "https" || url.host_str().is_none() {
            bail!("DoH 上游必须使用 HTTPS 且包含主机: {upstream}");
        }
    }
    Ok(upstreams)
}

async fn run_udp(
    socket: UdpSocket,
    client: reqwest::Client,
    upstreams: Vec<String>,
    mut shutdown: watch::Receiver<bool>,
) {
    let socket = Arc::new(socket);
    let concurrency = Arc::new(tokio::sync::Semaphore::new(256));
    let mut buffer = vec![0u8; DNS_MESSAGE_LIMIT];
    let mut inflight = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            Some(_) = inflight.join_next(), if !inflight.is_empty() => {}
            result = socket.recv_from(&mut buffer) => {
                let Ok((length, peer)) = result else {
                    continue;
                };
                if length == 0 {
                    continue;
                }
                let Ok(permit) = concurrency.clone().try_acquire_owned() else {
                    tracing::debug!("DoH UDP 并发查询达上限，丢弃新查询");
                    continue;
                };
                let query = buffer[..length].to_vec();
                let socket = socket.clone();
                let client = client.clone();
                let upstreams = upstreams.clone();
                inflight.spawn(async move {
                    let _permit = permit;
                    let response = resolve_query(&client, &upstreams, &query)
                        .await
                        .unwrap_or_else(|error| {
                            tracing::debug!("DoH DNS 查询失败: {error:#}");
                            servfail_response(&query).unwrap_or_default()
                        });
                    if !response.is_empty() {
                        let _ = socket.send_to(&response, peer).await;
                    }
                });
            }
        }
    }
    inflight.abort_all();
    while inflight.join_next().await.is_some() {}
}

async fn run_tcp(
    listener: TcpListener,
    client: reqwest::Client,
    upstreams: Vec<String>,
    mut shutdown: watch::Receiver<bool>,
) {
    let concurrency = Arc::new(tokio::sync::Semaphore::new(128));
    let mut inflight = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            Some(_) = inflight.join_next(), if !inflight.is_empty() => {}
            result = listener.accept() => {
                let Ok((stream, _)) = result else {
                    continue;
                };
                let Ok(permit) = concurrency.clone().try_acquire_owned() else {
                    continue;
                };
                let client = client.clone();
                let upstreams = upstreams.clone();
                inflight.spawn(async move {
                    let _permit = permit;
                    handle_tcp_connection(stream, client, upstreams).await;
                });
            }
        }
    }
    inflight.abort_all();
    while inflight.join_next().await.is_some() {}
}

async fn handle_tcp_connection(
    mut stream: TcpStream,
    client: reqwest::Client,
    upstreams: Vec<String>,
) {
    const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
    const MAX_QUERIES_PER_CONN: usize = 32;

    for _ in 0..MAX_QUERIES_PER_CONN {
        let mut length_bytes = [0u8; 2];
        match tokio::time::timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut length_bytes)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let length = u16::from_be_bytes(length_bytes) as usize;
        if length == 0 || length > DNS_MESSAGE_LIMIT {
            break;
        }
        let mut query = vec![0u8; length];
        match tokio::time::timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut query)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let response = resolve_query(&client, &upstreams, &query)
            .await
            .unwrap_or_else(|error| {
                tracing::debug!("DoH TCP DNS 查询失败: {error:#}");
                servfail_response(&query).unwrap_or_default()
            });
        if response.is_empty() || response.len() > DNS_MESSAGE_LIMIT {
            break;
        }
        let mut frame = Vec::with_capacity(2 + response.len());
        frame.extend_from_slice(&(response.len() as u16).to_be_bytes());
        frame.extend_from_slice(&response);
        if stream.write_all(&frame).await.is_err() {
            break;
        }
    }
    let _ = stream.shutdown().await;
}

async fn resolve_query(
    client: &reqwest::Client,
    upstreams: &[String],
    query: &[u8],
) -> Result<Vec<u8>> {
    if query.len() < 12 {
        bail!("DNS 查询消息过短");
    }
    let mut last_error = None;
    for upstream in upstreams {
        let result = async {
            let response = client
                .post(upstream)
                .header(ACCEPT, "application/dns-message")
                .header(CONTENT_TYPE, "application/dns-message")
                .body(query.to_vec())
                .send()
                .await
                .with_context(|| format!("连接 DoH 上游失败: {upstream}"))?;
            let status = response.status();
            if !status.is_success() {
                bail!("DoH 上游 {upstream} 返回 HTTP {status}");
            }
            let body = response
                .bytes()
                .await
                .context("读取 DoH 上游响应失败")?
                .to_vec();
            if body.len() < 12 {
                bail!("DoH 上游 {upstream} 返回了过短的 DNS 响应");
            }
            if body[..2] != query[..2] {
                bail!("DoH 上游 {upstream} 返回了不匹配的 DNS 事务 ID");
            }
            Ok(body)
        }
        .await;
        match result {
            Ok(body) => return Ok(body),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("没有可用的 DoH 上游")))
}

fn servfail_response(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut response = query[..12].to_vec();
    response[2] = (response[2] & 0x01) | 0x80;
    response[3] = (response[3] & 0xf0) | 0x02;
    response[4..12].fill(0);
    Some(response)
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(crate) use linux::{DohDnsGuard, recovery_snapshot};

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub(crate) use windows::{DohDnsGuard, recovery_snapshot};
