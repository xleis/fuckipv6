//! Exit Node internal L4 Proxy Server.
//!
//! Listens ONLY on the node's `fuckipv6` virtual LAN IPv4/IPv6 addresses
//! (port `41879`), so only authenticated peers inside the encrypted virtual LAN
//! can reach it. Performs native OS TCP/UDP outbound dialing with zero `iptables`
//! or `ip_forward` requirements, working identically on Linux, Windows, macOS,
//! Android, and routers.

use super::protocol::{
    read_target_addr, read_udp_frame, write_status_reply, write_udp_frame, TargetAddr,
    CMD_TCP_CONNECT, CMD_UDP_RELAY, EXIT_L4_PROXY_PORT, PROTO_VERSION, STATUS_DISABLED,
    STATUS_FAILED, STATUS_OK,
};
use anyhow::Result;
use fuckipv6_common::VirtualIps;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const DIAL_TIMEOUT: Duration = Duration::from_secs(12);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub struct ExitProxyServer {
    enabled: Arc<AtomicBool>,
    shutdown: Arc<Notify>,
    tasks: Vec<JoinHandle<()>>,
    listener_count: usize,
    #[cfg(target_os = "windows")]
    firewall: super::windows_firewall::ExitFirewallAllowance,
}

impl ExitProxyServer {
    /// Start L4 Exit Proxy listeners on the node's virtual LAN IPs.
    pub async fn start(assigned_ips: VirtualIps, enabled: Arc<AtomicBool>) -> Self {
        let shutdown = Arc::new(Notify::new());
        let mut tasks = Vec::new();
        let mut bind_ips = Vec::new();
        let mut bound_ips = Vec::new();
        if let Some(v4) = assigned_ips.ipv4 {
            bind_ips.push(IpAddr::V4(v4));
        }
        if let Some(v6) = assigned_ips.ipv6 {
            bind_ips.push(IpAddr::V6(v6));
        }

        for ip in bind_ips {
            let addr = SocketAddr::new(ip, EXIT_L4_PROXY_PORT);
            let mut bound = None;
            for attempt in 0..5 {
                match TcpListener::bind(addr).await {
                    Ok(listener) => {
                        bound = Some(listener);
                        break;
                    }
                    Err(error) if attempt < 4 => {
                        tracing::debug!(
                            listen = %addr,
                            attempt = attempt + 1,
                            error = %error,
                            "等待虚拟网卡地址就绪后重试绑定 L4 Exit 代理"
                        );
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    Err(error) => {
                        tracing::warn!(
                            listen = %addr,
                            error = %error,
                            "L4 Exit 代理服务绑定虚拟局域网地址失败"
                        );
                    }
                }
            }
            if let Some(listener) = bound {
                bound_ips.push(ip);
                tracing::info!(
                    listen = %addr,
                    "L4 Exit 代理服务已监听虚拟局域网地址"
                );
                let enabled_flag = Arc::clone(&enabled);
                let shutdown_flag = Arc::clone(&shutdown);
                tasks.push(tokio::spawn(async move {
                    accept_loop(listener, enabled_flag, shutdown_flag).await;
                }));
            }
        }

        #[cfg(target_os = "windows")]
        let firewall = super::windows_firewall::ExitFirewallAllowance::install(
            &bound_ips,
            EXIT_L4_PROXY_PORT,
        )
        .await;
        #[cfg(not(target_os = "windows"))]
        let _ = bound_ips;

        Self {
            enabled,
            shutdown,
            listener_count: tasks.len(),
            tasks,
            #[cfg(target_os = "windows")]
            firewall,
        }
    }

    /// Whether at least one virtual-LAN listener is accepting L4 proxy sessions.
    pub fn is_listening(&self) -> bool {
        self.listener_count > 0
    }

    pub fn set_enabled(&self, value: bool) {
        self.enabled.store(value, Ordering::Release);
    }

    pub fn shutdown(&mut self) {
        #[cfg(target_os = "windows")]
        self.firewall.remove_best_effort();
        self.shutdown.notify_waiters();
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

impl Drop for ExitProxyServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn accept_loop(listener: TcpListener, enabled: Arc<AtomicBool>, shutdown: Arc<Notify>) {
    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::debug!(error = %error, "L4 Exit 代理 accept 失败");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                let enabled_now = enabled.load(Ordering::Acquire);
                tokio::spawn(async move {
                    if let Err(error) = handle_client(stream, enabled_now).await {
                        tracing::debug!(
                            peer = %peer_addr,
                            error = %format!("{error:#}"),
                            "L4 Exit 代理会话结束"
                        );
                    }
                });
            }
        }
    }
}

async fn handle_client(mut stream: TcpStream, enabled: bool) -> Result<()> {
    let mut header = [0u8; 2];
    timeout(Duration::from_secs(5), stream.read_exact(&mut header)).await??;
    if header[0] != PROTO_VERSION {
        let _ = write_status_reply(&mut stream, STATUS_FAILED).await;
        return Ok(());
    }
    if !enabled {
        let _ = write_status_reply(&mut stream, STATUS_DISABLED).await;
        return Ok(());
    }

    match header[1] {
        CMD_TCP_CONNECT => handle_tcp_connect(stream).await,
        CMD_UDP_RELAY => handle_udp_relay(stream).await,
        _ => {
            let _ = write_status_reply(&mut stream, STATUS_FAILED).await;
            Ok(())
        }
    }
}

async fn handle_tcp_connect(mut client: TcpStream) -> Result<()> {
    let target = timeout(Duration::from_secs(5), read_target_addr(&mut client)).await??;
    let dial_res = match &target {
        TargetAddr::Socket(addr) => timeout(DIAL_TIMEOUT, TcpStream::connect(*addr)).await,
        TargetAddr::Domain(host, port) => {
            timeout(DIAL_TIMEOUT, TcpStream::connect((host.as_str(), *port))).await
        }
    };

    let mut upstream = match dial_res {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            s
        }
        Ok(Err(error)) => {
            tracing::debug!(target = ?target, error = %error, "L4 Exit TCP 建连失败");
            let _ = write_status_reply(&mut client, STATUS_FAILED).await;
            return Ok(());
        }
        Err(_) => {
            tracing::debug!(target = ?target, "L4 Exit TCP 建连超时");
            let _ = write_status_reply(&mut client, STATUS_FAILED).await;
            return Ok(());
        }
    };

    write_status_reply(&mut client, STATUS_OK).await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

async fn handle_udp_relay(mut client: TcpStream) -> Result<()> {
    // Bind dual-stack IPv6 (with v6only=false fallback to v4) or separate v4/v6 UDP sockets.
    let udp_v4 = UdpSocket::bind("0.0.0.0:0").await?;
    let udp_v6 = UdpSocket::bind("[::]:0").await.ok();

    write_status_reply(&mut client, STATUS_OK).await?;
    let (mut reader, mut writer) = client.into_split();
    let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(SocketAddr, Vec<u8>)>(256);

    let udp_v4 = Arc::new(udp_v4);
    let udp_v6 = udp_v6.map(Arc::new);

    let recv_v4 = {
        let sock = Arc::clone(&udp_v4);
        let tx = reply_tx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok((n, src)) = sock.recv_from(&mut buf).await {
                if tx.send((src, buf[..n].to_vec())).await.is_err() {
                    break;
                }
            }
        })
    };

    let recv_v6 = udp_v6.as_ref().map(|sock| {
        let sock = Arc::clone(sock);
        let tx = reply_tx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok((n, src)) = sock.recv_from(&mut buf).await {
                if tx.send((src, buf[..n].to_vec())).await.is_err() {
                    break;
                }
            }
        })
    });

    let write_task = tokio::spawn(async move {
        while let Some((src, payload)) = reply_rx.recv().await {
            if write_udp_frame(&mut writer, src, &payload).await.is_err() {
                break;
            }
            if writer.flush().await.is_err() {
                break;
            }
        }
    });

    loop {
        match timeout(UDP_IDLE_TIMEOUT, read_udp_frame(&mut reader)).await {
            Ok(Ok((dst, payload))) => {
                match dst {
                    SocketAddr::V4(_) => {
                        let _ = udp_v4.send_to(&payload, dst).await;
                    }
                    SocketAddr::V6(_) => {
                        if let Some(ref s6) = udp_v6 {
                            let _ = s6.send_to(&payload, dst).await;
                        }
                    }
                }
            }
            _ => break,
        }
    }

    recv_v4.abort();
    if let Some(t) = recv_v6 {
        t.abort();
    }
    write_task.abort();
    Ok(())
}
