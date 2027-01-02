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
use crate::p2p::connection::P2pEngine;
use crate::routing::exit_contribution::ExitContributionGate;
use crate::routing::exit_node::{client_matches_allowlist, is_exit_target_ip_allowed};
use anyhow::Result;
use fuckipv6_common::domain::NodeId;
use fuckipv6_common::VirtualIps;
use ipnet::IpNet;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const DIAL_TIMEOUT: Duration = Duration::from_secs(12);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_IDLE_POLL: Duration = Duration::from_secs(5);
const MAX_EXIT_SESSIONS: usize = 1024;
const TCP_RELAY_BUF_SIZE: usize = 16 * 1024;
const TCP_AUTH_RECHECK_INTERVAL_MS: u64 = 1_000;

/// Shared authorization and SSRF/LAN policy enforced on every L4 Exit proxy
/// connection and UDP frame.
pub(crate) struct ExitProxyAuthorizer {
    pub(crate) enabled: Arc<AtomicBool>,
    pub(crate) draining: Arc<AtomicBool>,
    pub(crate) allow_lan_access: Arc<AtomicBool>,
    pub(crate) allowed_clients: Arc<RwLock<Vec<String>>>,
    pub(crate) session_cancel: Arc<Notify>,
    pub(crate) p2p: P2pEngine,
    pub(crate) gate: ExitContributionGate,
    pub(crate) virtual_cidrs: Vec<IpNet>,
    pub(crate) assigned_ips: VirtualIps,
    session_limit: Arc<Semaphore>,
    active_clients: Arc<Mutex<HashMap<NodeId, usize>>>,
    total_clients: Arc<AtomicU64>,
}

impl ExitProxyAuthorizer {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        enabled: Arc<AtomicBool>,
        draining: Arc<AtomicBool>,
        allow_lan_access: Arc<AtomicBool>,
        allowed_clients: Arc<RwLock<Vec<String>>>,
        session_cancel: Arc<Notify>,
        p2p: P2pEngine,
        gate: ExitContributionGate,
        virtual_cidrs: Vec<IpNet>,
        assigned_ips: VirtualIps,
    ) -> Self {
        Self {
            enabled,
            draining,
            allow_lan_access,
            allowed_clients,
            session_cancel,
            p2p,
            gate,
            virtual_cidrs,
            assigned_ips,
            session_limit: Arc::new(Semaphore::new(MAX_EXIT_SESSIONS)),
            active_clients: Arc::new(Mutex::new(HashMap::new())),
            total_clients: Arc::new(AtomicU64::new(0)),
        }
    }

    fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    fn is_accepting_new(&self) -> bool {
        self.is_enabled() && !self.draining.load(Ordering::Acquire)
    }

    fn is_client_in_allowlist(&self, client_id: &str, node_id: &NodeId) -> bool {
        let list = self
            .allowed_clients
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        client_matches_allowlist(&list, client_id)
            || client_matches_allowlist(&list, node_id.as_str())
    }

    fn is_target_ip_allowed(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        // Never allow hairpinning back into the Exit node's own virtual IPs or
        // the mesh virtual subnets, even when `allow_lan_access` is enabled.
        if self.assigned_ips.ipv4.map(IpAddr::V4) == Some(canonical)
            || self.assigned_ips.ipv6.map(IpAddr::V6) == Some(canonical)
            || self
                .virtual_cidrs
                .iter()
                .any(|cidr| cidr.contains(&canonical))
        {
            return false;
        }
        is_exit_target_ip_allowed(canonical, self.allow_lan_access.load(Ordering::Acquire))
    }

    async fn authorize_new_peer(&self, peer_ip: IpAddr, now_unix_ms: u64) -> Option<NodeId> {
        if !self.is_accepting_new() {
            return None;
        }
        let peer = self.p2p.peer_by_ip(peer_ip.to_canonical()).await?;
        let requester = NodeId::from_public_key(&peer.public_key);
        if !self.is_client_in_allowlist(peer.client_id.as_ref(), &requester) {
            tracing::warn!(
                client = %requester,
                peer_ip = %peer_ip,
                "L4 Exit 代理拒绝不在允许名单中的客户端"
            );
            return None;
        }
        match self.gate.authorize(&requester, now_unix_ms) {
            Ok(_) => Some(requester),
            Err(denial) => {
                tracing::warn!(
                    client = %requester,
                    peer_ip = %peer_ip,
                    reason_code = denial.reason_code(),
                    "L4 Exit 代理拒绝未通过贡献治理授权的客户端"
                );
                None
            }
        }
    }

    fn active_client_count(&self) -> usize {
        self.active_clients
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    fn total_client_count(&self) -> u64 {
        self.total_clients.load(Ordering::Relaxed)
    }

    fn register_session(
        self: &Arc<Self>,
        node_id: NodeId,
        permit: OwnedSemaphorePermit,
    ) -> SessionGuard {
        {
            let mut active = self
                .active_clients
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let entry = active.entry(node_id.clone()).or_insert(0);
            if *entry == 0 {
                self.total_clients.fetch_add(1, Ordering::Relaxed);
            }
            *entry += 1;
        }
        SessionGuard {
            authorizer: Arc::clone(self),
            node_id,
            _permit: permit,
        }
    }
}

struct SessionGuard {
    authorizer: Arc<ExitProxyAuthorizer>,
    node_id: NodeId,
    _permit: OwnedSemaphorePermit,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let mut active = self
            .authorizer
            .active_clients
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = active.get_mut(&self.node_id) {
            if *count <= 1 {
                active.remove(&self.node_id);
            } else {
                *count -= 1;
            }
        }
    }
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub struct ExitProxyServer {
    authorizer: Arc<ExitProxyAuthorizer>,
    shutdown: Arc<Notify>,
    tasks: Vec<JoinHandle<()>>,
    listener_count: usize,
    #[cfg(target_os = "windows")]
    firewall: super::windows_firewall::ExitFirewallAllowance,
}

impl ExitProxyServer {
    /// Start L4 Exit Proxy listeners on the node's virtual LAN IPs.
    pub(crate) async fn start(
        assigned_ips: VirtualIps,
        authorizer: Arc<ExitProxyAuthorizer>,
    ) -> Self {
        let shutdown = Arc::new(Notify::new());
        let (tasks, bound_ips) = bind_listeners(&assigned_ips, &authorizer, &shutdown).await;

        #[cfg(target_os = "windows")]
        let firewall = super::windows_firewall::ExitFirewallAllowance::install(
            &bound_ips,
            EXIT_L4_PROXY_PORT,
        )
        .await;
        #[cfg(not(target_os = "windows"))]
        let _ = bound_ips;

        Self {
            authorizer,
            shutdown,
            listener_count: tasks.len(),
            tasks,
            #[cfg(target_os = "windows")]
            firewall,
        }
    }

    /// Rebind listeners after a TUN recreation or virtual IP refresh.
    pub async fn rebind(&mut self, assigned_ips: VirtualIps) {
        self.shutdown();
        let shutdown = Arc::new(Notify::new());
        let (tasks, bound_ips) = bind_listeners(&assigned_ips, &self.authorizer, &shutdown).await;
        #[cfg(target_os = "windows")]
        {
            self.firewall = super::windows_firewall::ExitFirewallAllowance::install(
                &bound_ips,
                EXIT_L4_PROXY_PORT,
            )
            .await;
        }
        #[cfg(not(target_os = "windows"))]
        let _ = bound_ips;
        self.shutdown = shutdown;
        self.listener_count = tasks.len();
        self.tasks = tasks;
    }

    /// Whether at least one virtual-LAN listener is accepting L4 proxy sessions.
    pub fn is_listening(&self) -> bool {
        self.listener_count > 0
    }

    pub fn active_clients(&self) -> u32 {
        u32::try_from(self.authorizer.active_client_count()).unwrap_or(u32::MAX)
    }

    pub fn total_clients(&self) -> u64 {
        self.authorizer.total_client_count()
    }

    pub fn set_enabled(&self, value: bool) {
        let was_enabled = self.authorizer.enabled.swap(value, Ordering::AcqRel);
        if !value && was_enabled {
            self.authorizer.session_cancel.notify_waiters();
        }
    }

    pub fn shutdown(&mut self) {
        #[cfg(target_os = "windows")]
        self.firewall.remove_best_effort();
        self.shutdown.notify_waiters();
        self.authorizer.session_cancel.notify_waiters();
        for task in self.tasks.drain(..) {
            task.abort();
        }
        self.listener_count = 0;
    }
}

impl Drop for ExitProxyServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn bind_listeners(
    assigned_ips: &VirtualIps,
    authorizer: &Arc<ExitProxyAuthorizer>,
    shutdown: &Arc<Notify>,
) -> (Vec<JoinHandle<()>>, Vec<IpAddr>) {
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
        for attempt in 0..8 {
            match TcpListener::bind(addr).await {
                Ok(listener) => {
                    bound = Some(listener);
                    break;
                }
                Err(error) if attempt < 7 => {
                    tracing::debug!(
                        listen = %addr,
                        attempt = attempt + 1,
                        error = %error,
                        "等待虚拟网卡地址就绪后重试绑定 L4 Exit 代理"
                    );
                    tokio::time::sleep(Duration::from_millis(250)).await;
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
            let auth = Arc::clone(authorizer);
            let shutdown_flag = Arc::clone(shutdown);
            tasks.push(tokio::spawn(async move {
                accept_loop(listener, auth, shutdown_flag).await;
            }));
        }
    }
    (tasks, bound_ips)
}

async fn accept_loop(
    listener: TcpListener,
    authorizer: Arc<ExitProxyAuthorizer>,
    shutdown: Arc<Notify>,
) {
    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            accepted = listener.accept() => {
                let (mut stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::debug!(error = %error, "L4 Exit 代理 accept 失败");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = authorizer.session_limit.clone().try_acquire_owned() else {
                    tracing::warn!(peer = %peer_addr, limit = MAX_EXIT_SESSIONS, "L4 Exit 代理并发会话已达上限，拒绝新连接");
                    let _ = write_status_reply(&mut stream, STATUS_FAILED).await;
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let auth = Arc::clone(&authorizer);
                let shutdown_flag = Arc::clone(&shutdown);
                tokio::spawn(async move {
                    if let Err(error) = handle_client(stream, peer_addr, auth, shutdown_flag, permit).await {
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

async fn handle_client(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    authorizer: Arc<ExitProxyAuthorizer>,
    shutdown: Arc<Notify>,
    permit: OwnedSemaphorePermit,
) -> Result<()> {
    let mut header = [0u8; 2];
    timeout(Duration::from_secs(5), stream.read_exact(&mut header)).await??;
    if header[0] != PROTO_VERSION {
        let _ = write_status_reply(&mut stream, STATUS_FAILED).await;
        return Ok(());
    }
    let Some(requester_node_id) = authorizer
        .authorize_new_peer(peer_addr.ip(), unix_time_ms())
        .await
    else {
        let _ = write_status_reply(&mut stream, STATUS_DISABLED).await;
        return Ok(());
    };
    let _session_guard = authorizer.register_session(requester_node_id.clone(), permit);

    match header[1] {
        CMD_TCP_CONNECT => {
            handle_tcp_connect(stream, requester_node_id, authorizer, shutdown).await
        }
        CMD_UDP_RELAY => handle_udp_relay(stream, requester_node_id, authorizer, shutdown).await,
        _ => {
            let _ = write_status_reply(&mut stream, STATUS_FAILED).await;
            Ok(())
        }
    }
}

async fn resolve_validated_tcp_targets(
    target: &TargetAddr,
    authorizer: &ExitProxyAuthorizer,
) -> Result<Vec<SocketAddr>> {
    let candidates: Vec<SocketAddr> = match target {
        TargetAddr::Socket(addr) => vec![SocketAddr::new(addr.ip().to_canonical(), addr.port())],
        TargetAddr::Domain(host, port) => {
            let resolved = timeout(DIAL_TIMEOUT, lookup_host((host.as_str(), *port))).await??;
            resolved
                .map(|addr| SocketAddr::new(addr.ip().to_canonical(), addr.port()))
                .collect()
        }
    };
    let mut allowed = Vec::with_capacity(candidates.len());
    for addr in candidates {
        if authorizer.is_target_ip_allowed(addr.ip()) {
            allowed.push(addr);
        } else {
            tracing::warn!(
                target = ?target,
                resolved = %addr,
                "L4 Exit 代理策略拒绝连接禁止的目标地址（回环/元数据/私有局域网/虚拟网段）"
            );
        }
    }
    Ok(allowed)
}

async fn relay_tcp_half<R, W>(
    mut reader: R,
    mut writer: W,
    requester_node_id: NodeId,
    authorizer: Arc<ExitProxyAuthorizer>,
    shutdown: Arc<Notify>,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; TCP_RELAY_BUF_SIZE];
    let mut last_recheck_ms = unix_time_ms();
    loop {
        let read_res = tokio::select! {
            _ = shutdown.notified() => return Ok(()),
            _ = authorizer.session_cancel.notified() => return Ok(()),
            res = reader.read(&mut buf) => res,
        };
        let n = match read_res {
            Ok(0) => {
                let _ = writer.shutdown().await;
                return Ok(());
            }
            Ok(n) => n,
            Err(error) => return Err(error.into()),
        };
        let now = unix_time_ms();
        if !authorizer.is_enabled() {
            return Ok(());
        }
        if now.saturating_sub(last_recheck_ms) >= TCP_AUTH_RECHECK_INTERVAL_MS {
            last_recheck_ms = now;
            if authorizer.gate.authorize(&requester_node_id, now).is_err() {
                return Ok(());
            }
        }
        writer.write_all(&buf[..n]).await?;
        authorizer.gate.record_forwarded_shared(n, now);
    }
}

async fn handle_tcp_connect(
    mut client: TcpStream,
    requester_node_id: NodeId,
    authorizer: Arc<ExitProxyAuthorizer>,
    shutdown: Arc<Notify>,
) -> Result<()> {
    let target = timeout(Duration::from_secs(5), read_target_addr(&mut client)).await??;
    let allowed_targets = match resolve_validated_tcp_targets(&target, &authorizer).await {
        Ok(targets) if !targets.is_empty() => targets,
        Ok(_) => {
            let _ = write_status_reply(&mut client, STATUS_FAILED).await;
            return Ok(());
        }
        Err(error) => {
            tracing::debug!(target = ?target, error = %error, "L4 Exit TCP 目标解析失败");
            let _ = write_status_reply(&mut client, STATUS_FAILED).await;
            return Ok(());
        }
    };

    // Connect strictly to the pre-validated IP(s) so DNS rebinding cannot
    // steer a second lookup onto loopback, link-local metadata, or private LAN.
    let dial_res = timeout(DIAL_TIMEOUT, async {
        let mut last_err = None;
        for addr in allowed_targets {
            match TcpStream::connect(addr).await {
                Ok(stream) => return Ok(stream),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no allowed target")
        }))
    })
    .await;

    let upstream = match dial_res {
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
    let (client_r, client_w) = client.into_split();
    let (upstream_r, upstream_w) = upstream.into_split();
    let up = relay_tcp_half(
        client_r,
        upstream_w,
        requester_node_id.clone(),
        Arc::clone(&authorizer),
        Arc::clone(&shutdown),
    );
    let down = relay_tcp_half(
        upstream_r,
        client_w,
        requester_node_id,
        authorizer,
        shutdown,
    );
    let _ = tokio::join!(up, down);
    Ok(())
}

async fn handle_udp_relay(
    mut client: TcpStream,
    requester_node_id: NodeId,
    authorizer: Arc<ExitProxyAuthorizer>,
    shutdown: Arc<Notify>,
) -> Result<()> {
    let udp_v4 = UdpSocket::bind("0.0.0.0:0").await?;
    let udp_v6 = UdpSocket::bind("[::]:0").await.ok();

    write_status_reply(&mut client, STATUS_OK).await?;
    let (mut reader, mut writer) = client.into_split();
    let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(SocketAddr, Vec<u8>)>(256);

    let started_at = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let reader_closed = Arc::new(Notify::new());

    let udp_v4 = Arc::new(udp_v4);
    let udp_v6 = udp_v6.map(Arc::new);

    let recv_v4 = {
        let sock = Arc::clone(&udp_v4);
        let tx = reply_tx.clone();
        let auth = Arc::clone(&authorizer);
        let activity = Arc::clone(&last_activity_ms);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok((n, src)) = sock.recv_from(&mut buf).await {
                let canonical_src = SocketAddr::new(src.ip().to_canonical(), src.port());
                if !auth.is_enabled() || !auth.is_target_ip_allowed(canonical_src.ip()) {
                    continue;
                }
                activity.store(started_at.elapsed().as_millis() as u64, Ordering::Release);
                auth.gate.record_forwarded_shared(n, unix_time_ms());
                if tx.send((canonical_src, buf[..n].to_vec())).await.is_err() {
                    break;
                }
            }
        })
    };

    let recv_v6 = udp_v6.as_ref().map(|sock| {
        let sock = Arc::clone(sock);
        let tx = reply_tx.clone();
        let auth = Arc::clone(&authorizer);
        let activity = Arc::clone(&last_activity_ms);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok((n, src)) = sock.recv_from(&mut buf).await {
                let canonical_src = SocketAddr::new(src.ip().to_canonical(), src.port());
                if !auth.is_enabled() || !auth.is_target_ip_allowed(canonical_src.ip()) {
                    continue;
                }
                activity.store(started_at.elapsed().as_millis() as u64, Ordering::Release);
                auth.gate.record_forwarded_shared(n, unix_time_ms());
                if tx.send((canonical_src, buf[..n].to_vec())).await.is_err() {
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

    // Run `read_udp_frame` in a dedicated task so idle polling never cancels a
    // partially-read frame on the TCP stream.
    let (up_tx, mut up_rx) = tokio::sync::mpsc::channel::<(SocketAddr, Vec<u8>)>(128);
    let read_closed = Arc::clone(&reader_closed);
    let read_task = tokio::spawn(async move {
        while let Ok(frame) = read_udp_frame(&mut reader).await {
            if up_tx.send(frame).await.is_err() {
                break;
            }
        }
        read_closed.notify_one();
    });

    let idle_limit_ms = UDP_IDLE_TIMEOUT.as_millis() as u64;
    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            _ = authorizer.session_cancel.notified() => break,
            _ = reader_closed.notified() => break,
            res = timeout(UDP_IDLE_POLL, up_rx.recv()) => match res {
                Ok(Some((dst, payload))) => {
                    let now = unix_time_ms();
                    if !authorizer.is_enabled()
                        || authorizer.gate.authorize(&requester_node_id, now).is_err()
                    {
                        break;
                    }
                    let canonical_dst = SocketAddr::new(dst.ip().to_canonical(), dst.port());
                    if !authorizer.is_target_ip_allowed(canonical_dst.ip()) {
                        tracing::debug!(
                            client = %requester_node_id,
                            dst = %canonical_dst,
                            "L4 Exit UDP 代理策略拒绝转发禁止的目标地址"
                        );
                        continue;
                    }
                    last_activity_ms.store(started_at.elapsed().as_millis() as u64, Ordering::Release);
                    let sent = match canonical_dst {
                        SocketAddr::V4(_) => udp_v4.send_to(&payload, canonical_dst).await.ok(),
                        SocketAddr::V6(_) => match udp_v6.as_ref() {
                            Some(s6) => s6.send_to(&payload, canonical_dst).await.ok(),
                            None => None,
                        },
                    };
                    if let Some(n) = sent {
                        authorizer.gate.record_forwarded_shared(n, now);
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    if !authorizer.is_enabled() {
                        break;
                    }
                    let now_ms = started_at.elapsed().as_millis() as u64;
                    let last_ms = last_activity_ms.load(Ordering::Acquire);
                    if now_ms.saturating_sub(last_ms) >= idle_limit_ms {
                        break;
                    }
                }
            },
        }
    }

    read_task.abort();
    recv_v4.abort();
    if let Some(t) = recv_v6 {
        t.abort();
    }
    write_task.abort();
    Ok(())
}
