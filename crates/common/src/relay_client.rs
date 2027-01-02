use anyhow::{Context, Result};
use bytes::Bytes;
use std::fmt;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch, Mutex, RwLock, Semaphore};

use crate::crypto::Identity;
use crate::domain::{NodeId, RelayMemberGrant};
use crate::protocol::{ErrorCode, RelayEndpoint};
use crate::quic::{
    build_pinned_quic_client_config_with_auth, export_quic_relay_channel_binding,
    recv_relay_message, send_relay_message, QuicCertificate, RelayMessage,
    RelayRegistrationBinding, MAX_QUIC_RELAY_PACKET_PAYLOAD_SIZE,
};

const RELAY_REGISTER_STREAM_ID: u64 = 0;
const RELAY_AUTHORIZATION_STREAM_ID: u64 = 1;
/// Bounded application ingress for packets received from a Relay.
///
/// A slow consumer applies backpressure to the forwarding stream instead of
/// allowing the client process to grow an unbounded packet queue.
pub const RELAY_INCOMING_QUEUE_CAPACITY: usize = 256;
/// Bound concurrent accepted streams on one client connection so one slow or
/// half-open relay stream cannot head-of-line block other packets while memory
/// remains bounded.
const RELAY_INCOMING_STREAM_CONCURRENCY: usize = 128;
/// Bound reading one relay packet frame on an accepted stream.
const RELAY_INCOMING_STREAM_READ_TIMEOUT: Duration = Duration::from_secs(3);
/// Bound writing ACK/Overloaded back on an accepted stream so half-open
/// streams cannot pin incoming concurrency permits indefinitely.
const RELAY_INCOMING_STREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(3);
/// Bound how long an accepted stream may wait behind a full application queue.
/// The relay server's forwarding timeout is 3 seconds, so acknowledging a
/// packet only after a longer wait would make the source retry it over
/// signaling while the original copy is still pending here.
const RELAY_INCOMING_ENQUEUE_TIMEOUT: Duration = Duration::from_millis(500);
/// Per-candidate handshake timeout for `connect_optimal`.
const RELAY_OPTIMAL_CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);
/// Once one candidate connects in `connect_optimal`, wait at most this long
/// for a lower-latency sibling before returning the best connected relay.
const RELAY_OPTIMAL_BEST_SETTLE_WINDOW: Duration = Duration::from_millis(500);

#[derive(Clone)]
pub struct QuicRelayClient {
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    incoming_rx: Arc<Mutex<mpsc::Receiver<RelayPacket>>>,
    member_grant: Arc<RwLock<RelayMemberGrant>>,
    auth_update_lock: Arc<Mutex<()>>,
    incoming_task: Arc<IncomingTask>,
}

struct IncomingTask {
    shutdown: watch::Sender<bool>,
    handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl IncomingTask {
    async fn stop(&self) {
        self.shutdown.send_replace(true);
        let mut slot = self.handle.lock().await;
        if let Some(task) = slot.as_mut() {
            task.abort();
            let result = task.await;
            slot.take();
            if let Err(error) = result {
                if !error.is_cancelled() {
                    tracing::error!(%error, "Relay receive task failed");
                }
            }
        }
    }
}

impl Drop for IncomingTask {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
        if let Some(task) = self.handle.get_mut().take() {
            task.abort();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPacket {
    pub src_ip: Ipv6Addr,
    pub dst_ip: Ipv6Addr,
    pub payload: Bytes,
}

/// Result of one relay packet exchange.
///
/// A server-side rejection or an oversized local packet only invalidates that
/// packet: the authenticated relay connection remains usable and should not be
/// torn down by the caller. Only transport errors indicate that the connection
/// itself may have failed.
#[derive(Debug)]
pub enum RelaySendError {
    Rejected { code: u16, message: String },
    UnexpectedResponse(RelayMessage),
    PayloadTooLarge { payload_len: usize, limit: usize },
    Transport(anyhow::Error),
}

impl RelaySendError {
    pub fn is_connection_fatal(&self) -> bool {
        matches!(self, Self::Transport(_) | Self::UnexpectedResponse(_))
    }

    pub fn is_destination_offline(&self) -> bool {
        matches!(
            self,
            Self::Rejected { code, .. } if *code == ErrorCode::NotFound.as_u16()
        )
    }
}

impl fmt::Display for RelaySendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { code, message } => {
                write!(f, "QUIC relay 转发失败: {code} {message}")
            }
            Self::UnexpectedResponse(response) => {
                write!(f, "QUIC relay 返回了非预期响应: {response:?}")
            }
            Self::PayloadTooLarge { payload_len, limit } => {
                write!(
                    f,
                    "QUIC relay 加密载荷超出单帧上限: {payload_len} > {limit}"
                )
            }
            Self::Transport(error) => write!(f, "{error:#}"),
        }
    }
}

impl std::error::Error for RelaySendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

/// Payload accepted by [`QuicRelayClient::send_packet`].
///
/// An owned [`Bytes`] is forwarded without copying. Borrowed byte slices are a
/// compatibility path for callers that only have transient buffers and pay one
/// explicit copy at this boundary.
pub trait IntoRelayPayload {
    fn into_relay_payload(self) -> Bytes;
}

impl IntoRelayPayload for Bytes {
    fn into_relay_payload(self) -> Bytes {
        self
    }
}

impl IntoRelayPayload for &[u8] {
    fn into_relay_payload(self) -> Bytes {
        Bytes::copy_from_slice(self)
    }
}

impl IntoRelayPayload for &Vec<u8> {
    fn into_relay_payload(self) -> Bytes {
        Bytes::copy_from_slice(self)
    }
}

impl QuicRelayClient {
    pub async fn connect(
        relay_addr: SocketAddr,
        expected_server_pin: [u8; 32],
        server_name: &str,
        identity: &Identity,
        virtual_ip: Ipv6Addr,
        member_grant: &RelayMemberGrant,
    ) -> Result<Self> {
        validate_member_grant(identity, member_grant)?;
        let bind_addr = if relay_addr.is_ipv6() {
            SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
        };
        let client_certificate = QuicCertificate::from_identity(identity)?;
        let client_certificate_public_key_pin = client_certificate.public_key_pin;
        let mut endpoint =
            quinn::Endpoint::client(bind_addr).context("无法创建 QUIC relay 客户端 endpoint")?;
        endpoint.set_default_client_config(build_pinned_quic_client_config_with_auth(
            expected_server_pin,
            &client_certificate,
        )?);

        let connection = endpoint
            .connect(relay_addr, server_name)
            .with_context(|| format!("无法连接 QUIC relay: {relay_addr}"))?
            .await
            .context("QUIC relay 握手失败")?;

        register_relay_connection(
            &connection,
            identity,
            virtual_ip,
            expected_server_pin,
            client_certificate_public_key_pin,
            member_grant,
        )
        .await?;
        let (incoming_tx, incoming_rx) = mpsc::channel(RELAY_INCOMING_QUEUE_CAPACITY);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let incoming_task = spawn_incoming_task(connection.clone(), incoming_tx, shutdown_rx);

        Ok(Self {
            endpoint,
            connection,
            incoming_rx: Arc::new(Mutex::new(incoming_rx)),
            member_grant: Arc::new(RwLock::new(member_grant.clone())),
            auth_update_lock: Arc::new(Mutex::new(())),
            incoming_task: Arc::new(IncomingTask {
                shutdown: shutdown_tx,
                handle: Mutex::new(Some(incoming_task)),
            }),
        })
    }

    /// Return the signed grant currently accepted by the Relay.
    pub async fn current_member_grant(&self) -> RelayMemberGrant {
        self.member_grant.read().await.clone()
    }

    /// Returns `true` once the underlying QUIC transport has entered the closed state.
    pub fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }

    /// Replace the signed authorization on the live connection before the
    /// current grant expires. A rejected update leaves both the local copy and
    /// the Relay registration unchanged.
    pub async fn update_authorization(
        &self,
        identity: &Identity,
        member_grant: &RelayMemberGrant,
    ) -> Result<()> {
        // Serialize concurrent authorization renewals so an older ACK arriving
        // late cannot overwrite a newer accepted grant.
        let _auth_guard = self.auth_update_lock.lock().await;
        validate_member_grant(identity, member_grant)?;
        let current = self.member_grant.read().await.clone();
        member_grant
            .validate_binding(
                &current.network_id,
                &current.provider_node_id,
                &current.consumer_node_id,
                now_unix_ms(),
            )
            .map_err(anyhow::Error::new)?;
        if member_grant.issued_at_unix_ms < current.issued_at_unix_ms
            || member_grant.expires_at_unix_ms <= current.expires_at_unix_ms
            || member_grant.nonce == current.nonce
        {
            anyhow::bail!("Relay 授权更新没有延长有效期或复用了 nonce");
        }

        let update = RelayMessage::UpdateAuthorization {
            member_grant: Box::new(member_grant.clone()),
        };
        let (mut send, mut recv) = self
            .connection
            .open_bi()
            .await
            .context("无法打开 QUIC relay 授权更新流")?;
        send_relay_message(&mut send, RELAY_AUTHORIZATION_STREAM_ID, &update)
            .await
            .context("无法发送 QUIC relay 授权更新")?;
        let (_, response) = recv_relay_message(&mut recv)
            .await
            .context("无法读取 QUIC relay 授权更新响应")?;
        match response {
            RelayMessage::AuthorizationAck { accepted: true, .. } => {
                *self.member_grant.write().await = member_grant.clone();
                Ok(())
            }
            RelayMessage::AuthorizationAck { message, .. } => {
                anyhow::bail!("QUIC relay 授权更新被拒绝: {message}")
            }
            RelayMessage::Error { code, message } => {
                anyhow::bail!("QUIC relay 授权更新失败: {code} {message}")
            }
            other => anyhow::bail!("QUIC relay 授权更新返回了非预期响应: {:?}", other),
        }
    }

    /// 从多个候选 QUIC 中继节点中并发探测并选择延迟最低的最佳中继
    pub async fn connect_optimal(
        relays: &[RelayEndpoint],
        identity: &Identity,
        virtual_ip: Ipv6Addr,
        member_grants: &[RelayMemberGrant],
    ) -> Result<Self> {
        if relays.is_empty() {
            anyhow::bail!("No candidate relay endpoints provided");
        }
        if relays.len() == 1 {
            let ep = &relays[0];
            let grant = member_grant_for_endpoint(ep, identity, member_grants)?;
            return Self::connect(
                ep.addr,
                ep.public_key_pin,
                &ep.server_name,
                identity,
                virtual_ip,
                grant,
            )
            .await;
        }

        // Group endpoints that belong to the same Relay server instance
        // (same provider + certificate pin, e.g. dual-stack IPv4 & IPv6).
        // Racing two addresses of the *same* server concurrently causes the
        // slower registration to evict the faster connection on the server.
        // Probe siblings sequentially within each group while still racing
        // distinct Relay providers concurrently.
        let mut groups: Vec<((Option<NodeId>, [u8; 32]), Vec<(RelayEndpoint, RelayMemberGrant)>)> =
            Vec::new();
        for ep in relays.iter().cloned() {
            let grant = match member_grant_for_endpoint(&ep, identity, member_grants) {
                Ok(grant) => grant.clone(),
                Err(error) => {
                    tracing::debug!(
                        "QUIC 中继 {} ({}) 缺少匹配的签名授权: {error:#}",
                        ep.server_name,
                        ep.addr
                    );
                    continue;
                }
            };
            let key = (ep.provider_node_id.clone(), ep.public_key_pin);
            if let Some((_, entries)) = groups.iter_mut().find(|(k, _)| *k == key) {
                entries.push((ep, grant));
            } else {
                groups.push((key, vec![(ep, grant)]));
            }
        }

        let mut tasks = tokio::task::JoinSet::new();
        for (_, entries) in groups {
            let id = identity.clone();
            tasks.spawn(async move {
                let mut last_err = None;
                for (ep, grant) in entries {
                    let start = std::time::Instant::now();
                    let connected = tokio::time::timeout(
                        RELAY_OPTIMAL_CONNECT_ATTEMPT_TIMEOUT,
                        Self::connect(
                            ep.addr,
                            ep.public_key_pin,
                            &ep.server_name,
                            &id,
                            virtual_ip,
                            &grant,
                        ),
                    )
                    .await;
                    match connected {
                        Ok(Ok(client)) => {
                            let rtt = client.connection.rtt();
                            let elapsed = start.elapsed();
                            let score = rtt.min(elapsed);
                            tracing::info!(
                                "QUIC 中继 {} ({}) 握手成功, 评分延迟: {:?}",
                                ep.server_name,
                                ep.addr,
                                score
                            );
                            return Ok((client, score, ep));
                        }
                        Ok(Err(e)) => {
                            tracing::debug!(
                                "QUIC 中继 {} ({}) 连接失败: {:?}",
                                ep.server_name,
                                ep.addr,
                                e
                            );
                            last_err = Some(e);
                        }
                        Err(_) => {
                            tracing::debug!(
                                "QUIC 中继 {} ({}) 连接超时 ({:?})",
                                ep.server_name,
                                ep.addr,
                                RELAY_OPTIMAL_CONNECT_ATTEMPT_TIMEOUT
                            );
                            last_err = Some(anyhow::anyhow!("QUIC 中继握手超时"));
                        }
                    }
                }
                Err(last_err.unwrap_or_else(|| anyhow::anyhow!("QUIC 中继候选连接均失败")))
            });
        }

        let mut best: Option<(Self, std::time::Duration, RelayEndpoint)> = None;
        let mut settle_deadline: Option<tokio::time::Instant> = None;
        loop {
            let next = match settle_deadline {
                Some(deadline) => match tokio::time::timeout_at(deadline, tasks.join_next()).await {
                    Ok(next) => next,
                    Err(_) => {
                        tasks.abort_all();
                        // Drain any tasks that finished just before abort so
                        // their QUIC handles are closed cleanly rather than
                        // lingering on the server until idle timeout.
                        while let Some(finished) = tasks.join_next().await {
                            if let Ok(Ok((client, _, _))) = finished {
                                client.close().await;
                            }
                        }
                        break;
                    }
                },
                None => tasks.join_next().await,
            };
            let Some(res) = next else {
                break;
            };
            if let Ok(Ok((client, score, ep))) = res {
                if settle_deadline.is_none() {
                    settle_deadline =
                        Some(tokio::time::Instant::now() + RELAY_OPTIMAL_BEST_SETTLE_WINDOW);
                }
                if let Some((best_client, best_score, _)) = &best {
                    if score < *best_score {
                        best_client.close().await;
                        best = Some((client, score, ep));
                    } else {
                        client.close().await;
                    }
                } else {
                    best = Some((client, score, ep));
                }
            }
        }

        if let Some((client, score, ep)) = best {
            tracing::info!(
                "选定最佳 QUIC 中继节点: {} ({}), 延迟: {:?}",
                ep.server_name,
                ep.addr,
                score
            );
            Ok(client)
        } else {
            anyhow::bail!("所有候选 QUIC 中继节点连接均失败");
        }
    }

    pub async fn send_packet(
        &self,
        stream_id: u64,
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        payload: impl IntoRelayPayload,
    ) -> std::result::Result<(), RelaySendError> {
        let payload = payload.into_relay_payload();
        if payload.len() > MAX_QUIC_RELAY_PACKET_PAYLOAD_SIZE {
            return Err(RelaySendError::PayloadTooLarge {
                payload_len: payload.len(),
                limit: MAX_QUIC_RELAY_PACKET_PAYLOAD_SIZE,
            });
        }
        // Fast path: send over RFC 9221 QUIC DATAGRAM when negotiated by the
        // relay server and within the current datagram PMTU. Eliminates
        // per-packet `open_bi()` + 2-RTT `RegisterAck` + head-of-line blocking,
        // while seamlessly falling back to bidi streams for older relays or
        // oversized packets.
        if let Some(max_dgram) = self.connection.max_datagram_size() {
            let wire_len = crate::quic::QUIC_RELAY_DATAGRAM_HEADER_LEN + payload.len();
            if wire_len <= max_dgram {
                let dgram = crate::quic::encode_relay_datagram(src_ip, dst_ip, payload.as_ref());
                match self.connection.send_datagram(dgram) {
                    Ok(()) => return Ok(()),
                    Err(quinn::SendDatagramError::TooLarge) => {}
                    Err(quinn::SendDatagramError::UnsupportedByPeer)
                    | Err(quinn::SendDatagramError::Disabled) => {}
                    Err(quinn::SendDatagramError::ConnectionLost(err)) => {
                        return Err(RelaySendError::Transport(
                            anyhow::Error::new(err).context("QUIC relay datagram 发送时连接中断"),
                        ));
                    }
                }
            }
        }
        let packet = RelayMessage::Packet {
            src_ip,
            dst_ip,
            payload,
        };
        let (mut send, mut recv) = self
            .connection
            .open_bi()
            .await
            .context("无法打开 QUIC relay 发送流")
            .map_err(RelaySendError::Transport)?;
        if let Err(err) = send_relay_message(&mut send, stream_id, &packet).await {
            if self.connection.close_reason().is_none() && is_single_stream_reset(&err) {
                return Err(RelaySendError::Rejected {
                    code: ErrorCode::Overloaded.as_u16(),
                    message: format!("relay stream stopped by peer: {err}"),
                });
            }
            return Err(RelaySendError::Transport(err));
        }

        let (_, response) = match recv_relay_message(&mut recv).await {
            Ok(resp) => resp,
            Err(err) => {
                if self.connection.close_reason().is_none() && is_single_stream_reset(&err) {
                    return Err(RelaySendError::Rejected {
                        code: ErrorCode::Overloaded.as_u16(),
                        message: format!("relay response stream reset by peer: {err}"),
                    });
                }
                return Err(RelaySendError::Transport(
                    err.context("无法读取 QUIC relay 发送响应"),
                ));
            }
        };
        match response {
            RelayMessage::RegisterAck { accepted: true, .. } => Ok(()),
            RelayMessage::Error { code, message } => Err(RelaySendError::Rejected { code, message }),
            other => Err(RelaySendError::UnexpectedResponse(other)),
        }
    }

    pub async fn recv_packet(&self) -> Option<RelayPacket> {
        self.incoming_rx.lock().await.recv().await
    }

    /// Receive up to `max` ready relay packets without waiting after the first
    /// packet arrives, allowing callers to decrypt and write TUN batches.
    pub async fn recv_batch(&self, max: usize) -> Option<Vec<RelayPacket>> {
        let mut rx = self.incoming_rx.lock().await;
        let first = rx.recv().await?;
        let limit = max.max(1);
        let mut batch = Vec::with_capacity(limit.min(RELAY_INCOMING_QUEUE_CAPACITY));
        batch.push(first);
        while batch.len() < limit {
            match rx.try_recv() {
                Ok(packet) => batch.push(packet),
                Err(_) => break,
            }
        }
        Some(batch)
    }

    pub async fn close(&self) {
        self.connection.close(0u32.into(), b"done");
        self.endpoint.close(0u32.into(), b"done");
        self.incoming_task.stop().await;
        // Avoid deadlocking if a caller is still draining the final buffered
        // packet under `incoming_rx`: the channel closes automatically once
        // `incoming_task` drops its senders.
        if let Ok(mut incoming) =
            tokio::time::timeout(Duration::from_millis(100), self.incoming_rx.lock()).await
        {
            incoming.close();
            while incoming.try_recv().is_ok() {}
        }
    }
}

async fn register_relay_connection(
    connection: &quinn::Connection,
    identity: &Identity,
    virtual_ip: Ipv6Addr,
    server_public_key_pin: [u8; 32],
    client_certificate_public_key_pin: [u8; 32],
    member_grant: &RelayMemberGrant,
) -> Result<()> {
    let timestamp = now_secs();
    let public_key = identity.public_key();
    let registration = RelayRegistrationBinding {
        client_id: identity.client_id(),
        virtual_ip,
        public_key: &public_key,
        timestamp,
        server_public_key_pin,
        client_certificate_public_key_pin,
        tls_channel_binding: export_quic_relay_channel_binding(connection)?,
    };
    let signature = identity.sign(&registration.challenge()).to_bytes().to_vec();
    let register = RelayMessage::Register {
        client_id: identity.client_id().to_string(),
        virtual_ip,
        public_key: public_key.clone(),
        timestamp,
        server_public_key_pin,
        client_certificate_public_key_pin,
        tls_channel_binding: registration.tls_channel_binding,
        signature,
        member_grant: Some(Box::new(member_grant.clone())),
    };

    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .context("无法打开 QUIC relay 注册流")?;
    send_relay_message(&mut send, RELAY_REGISTER_STREAM_ID, &register)
        .await
        .context("无法发送 QUIC relay 注册消息")?;
    let (_, response) = recv_relay_message(&mut recv)
        .await
        .context("无法读取 QUIC relay 注册响应")?;

    match response {
        RelayMessage::RegisterAck { accepted: true, .. } => Ok(()),
        RelayMessage::RegisterAck { message, .. } => {
            anyhow::bail!("QUIC relay 注册被拒绝: {message}")
        }
        RelayMessage::Error { code, message } => {
            anyhow::bail!("QUIC relay 注册失败: {code} {message}")
        }
        other => anyhow::bail!("QUIC relay 注册返回了非预期响应: {:?}", other),
    }
}

fn is_single_stream_reset(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<quinn::WriteError>()
            .is_some_and(|e| matches!(e, quinn::WriteError::Stopped(_)))
            || cause
                .downcast_ref::<quinn::ReadError>()
                .is_some_and(|e| matches!(e, quinn::ReadError::Reset(_)))
    })
}

fn spawn_incoming_task(
    connection: quinn::Connection,
    incoming_tx: mpsc::Sender<RelayPacket>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let dgram_conn = connection.clone();
        let dgram_tx = incoming_tx.clone();
        let mut dgram_shutdown = shutdown_rx.clone();
        let dgram_task = tokio::spawn(async move {
            loop {
                let read = tokio::select! {
                    biased;
                    changed = dgram_shutdown.changed() => {
                        if changed.is_err() || *dgram_shutdown.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = dgram_conn.read_datagram() => res,
                };
                match read {
                    Ok(bytes) => {
                        if let Some((src_ip, dst_ip, payload)) =
                            crate::quic::decode_relay_datagram(bytes)
                        {
                            let _ = dgram_tx.try_send(RelayPacket {
                                src_ip,
                                dst_ip,
                                payload,
                            });
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        let stream_permits = Arc::new(Semaphore::new(RELAY_INCOMING_STREAM_CONCURRENCY));
        let mut stream_tasks = tokio::task::JoinSet::new();
        loop {
            while stream_tasks.try_join_next().is_some() {}
            let permit = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                _ = stream_tasks.join_next(), if !stream_tasks.is_empty() => continue,
                permit = stream_permits.clone().acquire_owned() => match permit {
                    Ok(permit) => permit,
                    Err(_) => break,
                }
            };

            let accepted = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                _ = stream_tasks.join_next(), if !stream_tasks.is_empty() => continue,
                stream = connection.accept_bi() => stream,
            };
            let (mut send, mut recv) = match accepted {
                Ok(stream) => stream,
                Err(err) => {
                    tracing::debug!("QUIC relay 接收流结束: {err:#}");
                    break;
                }
            };

            let tx = incoming_tx.clone();
            let mut stream_shutdown = shutdown_rx.clone();
            stream_tasks.spawn(async move {
                let _permit = permit;
                let result = async {
                    let read = tokio::select! {
                        biased;
                        changed = stream_shutdown.changed() => {
                            if changed.is_err() || *stream_shutdown.borrow() {
                                return Ok(());
                            }
                            tokio::time::timeout(
                                RELAY_INCOMING_STREAM_READ_TIMEOUT,
                                recv_relay_message(&mut recv),
                            )
                            .await
                        }
                        res = tokio::time::timeout(
                            RELAY_INCOMING_STREAM_READ_TIMEOUT,
                            recv_relay_message(&mut recv),
                        ) => res,
                    };
                    let (stream_id, message) = read
                        .context("QUIC relay 接收流读取超时")??;
                    match message {
                        RelayMessage::Packet {
                            src_ip,
                            dst_ip,
                            payload,
                        } => {
                            let queued = tokio::time::timeout(
                                RELAY_INCOMING_ENQUEUE_TIMEOUT,
                                tx.send(RelayPacket {
                                    src_ip,
                                    dst_ip,
                                    payload,
                                }),
                            )
                            .await;
                            match queued {
                                Ok(Ok(())) => {
                                    let ack = RelayMessage::RegisterAck {
                                        accepted: true,
                                        message: "accepted".to_string(),
                                    };
                                    let write = tokio::select! {
                                        biased;
                                        changed = stream_shutdown.changed() => {
                                            if changed.is_err() || *stream_shutdown.borrow() {
                                                return Ok(());
                                            }
                                            tokio::time::timeout(
                                                RELAY_INCOMING_STREAM_WRITE_TIMEOUT,
                                                send_relay_message(&mut send, stream_id, &ack),
                                            )
                                            .await
                                        }
                                        res = tokio::time::timeout(
                                            RELAY_INCOMING_STREAM_WRITE_TIMEOUT,
                                            send_relay_message(&mut send, stream_id, &ack),
                                        ) => res,
                                    };
                                    write.context("QUIC relay 确认回写超时")??;
                                }
                                Ok(Err(_)) => anyhow::bail!("Relay 入站队列已关闭"),
                                Err(_) => {
                                    let overloaded = RelayMessage::error(
                                        ErrorCode::Overloaded,
                                        "destination relay ingress queue congested",
                                    );
                                    let _ = tokio::time::timeout(
                                        RELAY_INCOMING_STREAM_WRITE_TIMEOUT,
                                        send_relay_message(&mut send, stream_id, &overloaded),
                                    )
                                    .await;
                                    anyhow::bail!(
                                        "Relay 入站队列拥塞，等待 {:?} 后拒绝确认",
                                        RELAY_INCOMING_ENQUEUE_TIMEOUT
                                    );
                                }
                            }
                        }
                        RelayMessage::Error { code, message } => {
                            tracing::warn!("QUIC relay 服务端返回错误: {code} {message}");
                        }
                        other => {
                            tracing::warn!("QUIC relay 接收流忽略非 Packet 消息: {:?}", other);
                        }
                    }
                    Ok::<(), anyhow::Error>(())
                }
                .await;

                if let Err(err) = result {
                    tracing::warn!("QUIC relay 接收流处理失败: {err:#}");
                }
            });
        }
        dgram_task.abort();
        stream_tasks.abort_all();
        while stream_tasks.join_next().await.is_some() {}
    })
}

fn now_secs() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn validate_member_grant(identity: &Identity, grant: &RelayMemberGrant) -> Result<()> {
    let consumer_node_id = NodeId::from_public_key(&identity.public_key());
    if grant.consumer_node_id != consumer_node_id {
        anyhow::bail!("Relay 签名授权属于其他消费者身份");
    }
    let grant_public_key = grant
        .consumer_public_key
        .to_bytes()
        .map_err(anyhow::Error::new)?;
    if grant_public_key != identity.public_key_bytes() {
        anyhow::bail!("Relay 签名授权公钥与当前身份不一致");
    }
    grant.validate_at(now_unix_ms()).map_err(anyhow::Error::new)
}

fn member_grant_for_endpoint<'a>(
    endpoint: &RelayEndpoint,
    identity: &Identity,
    grants: &'a [RelayMemberGrant],
) -> Result<&'a RelayMemberGrant> {
    let provider_node_id = endpoint
        .provider_node_id
        .as_ref()
        .context("Relay endpoint missing provider identity")?;
    let consumer_node_id = NodeId::from_public_key(&identity.public_key());
    grants
        .iter()
        .find(|grant| {
            &grant.provider_node_id == provider_node_id
                && grant.consumer_node_id == consumer_node_id
        })
        .context("Relay endpoint has no matching signed member grant")
}

fn now_unix_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}
