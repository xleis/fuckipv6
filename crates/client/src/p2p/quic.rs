use anyhow::{Context, Result};
use ed25519_dalek::VerifyingKey;
use fuckipv6_common::{
    build_pinned_quic_client_config, build_pinned_quic_client_config_with_auth,
    build_quic_server_config, generate_self_signed_quic_certificate, recv_quic_frame,
    send_quic_frame, write_quic_frame, Identity, QuicCertificate, QuicFrame, ZeroRttSelfTestReport,
};
use fuckipv6_secure_session::handshake::identity_id;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Instant;

use super::admission::{AdmissionIdentity, HandshakeAdmission, HandshakeAdmissionMetrics};

pub fn build_server_config(certificate: &QuicCertificate) -> Result<quinn::ServerConfig> {
    build_quic_server_config(certificate)
}

pub fn build_client_config(expected_server_pin: [u8; 32]) -> Result<quinn::ClientConfig> {
    build_pinned_quic_client_config(expected_server_pin)
}

pub fn generate_node_certificate() -> Result<QuicCertificate> {
    generate_self_signed_quic_certificate(vec!["fuckipv6.local".to_string()])
}

fn build_authenticated_client_config(
    expected_server_pin: [u8; 32],
    certificate: &QuicCertificate,
) -> Result<quinn::ClientConfig> {
    build_pinned_quic_client_config_with_auth(expected_server_pin, certificate)
}

fn generate_client_certificate() -> Result<QuicCertificate> {
    QuicCertificate::from_identity(&Identity::generate()?)
}

pub async fn send_frame(stream: &mut quinn::SendStream, frame: &QuicFrame) -> Result<()> {
    send_quic_frame(stream, frame).await
}

pub async fn recv_frame(stream: &mut quinn::RecvStream) -> Result<QuicFrame> {
    recv_quic_frame(stream).await
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicSelfTestReport {
    pub server_addr: SocketAddr,
    pub echoed: QuicFrame,
}

pub async fn run_loopback_self_test(certificate: &QuicCertificate) -> Result<QuicSelfTestReport> {
    let server_config = build_server_config(certificate)?;
    let server = quinn::Endpoint::server(
        server_config,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .context("无法启动 QUIC loopback 服务端")?;
    let server_addr = server
        .local_addr()
        .context("无法读取 QUIC loopback 服务端地址")?;

    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let client_certificate = generate_client_certificate()?;

    let server_future = async move {
        let incoming = server
            .accept()
            .await
            .ok_or_else(|| anyhow::anyhow!("QUIC loopback 服务端未收到连接"))?;
        let connection = incoming.await.context("QUIC loopback 服务端握手失败")?;
        let (mut send, mut recv) = connection
            .accept_bi()
            .await
            .context("QUIC loopback 服务端无法接受双向流")?;
        let frame = recv_frame(&mut recv).await?;
        send_frame(&mut send, &frame).await?;
        let _ = done_rx.await;
        Ok::<(), anyhow::Error>(())
    };

    let client_future = async {
        let mut client =
            quinn::Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .context("无法启动 QUIC loopback 客户端")?;
        client.set_default_client_config(build_authenticated_client_config(
            certificate.public_key_pin,
            &client_certificate,
        )?);
        let connection = client
            .connect(server_addr, "fuckipv6.local")
            .context("无法发起 QUIC loopback 连接")?
            .await
            .context("QUIC loopback 客户端握手失败")?;

        let (mut send, mut recv) = connection
            .open_bi()
            .await
            .context("QUIC loopback 客户端无法打开双向流")?;
        let frame = QuicFrame {
            stream_id: 0,
            payload: b"quic-self-test".to_vec(),
        };
        send_frame(&mut send, &frame).await?;
        let echoed = recv_frame(&mut recv).await?;
        let _ = done_tx.send(());
        connection.close(0u32.into(), b"done");
        client.wait_idle().await;
        Ok::<QuicFrame, anyhow::Error>(echoed)
    };

    let (server_result, client_result) = tokio::join!(server_future, client_future);
    server_result?;
    let echoed = client_result?;

    Ok(QuicSelfTestReport {
        server_addr,
        echoed,
    })
}

pub async fn run_zero_rtt_reconnect_self_test(
    certificate: &QuicCertificate,
) -> Result<ZeroRttSelfTestReport> {
    fuckipv6_common::run_quic_zero_rtt_reconnect_self_test(certificate).await
}

use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex, RwLock};

type PersistentPeerSendStream = Arc<Mutex<Option<quinn::SendStream>>>;

/// 端到端直连 P2P QUIC 网格引擎
#[derive(Clone)]
pub struct QuicP2pMesh {
    endpoint: quinn::Endpoint,
    certificate: QuicCertificate,
    client_certificate: QuicCertificate,
    active_peers: Arc<RwLock<HashMap<Ipv6Addr, quinn::Connection>>>,
    active_streams: Arc<RwLock<HashMap<Ipv6Addr, PersistentPeerSendStream>>>,
    handshake_admission: Arc<HandshakeAdmission>,
}

impl QuicP2pMesh {
    pub fn new(bind_addr: SocketAddr) -> Result<Self> {
        Self::new_with_admission(bind_addr, HandshakeAdmission::shared_default())
    }

    /// Build a QUIC mesh that shares handshake capacity with the UDP runtime.
    pub(crate) fn new_with_admission(
        bind_addr: SocketAddr,
        handshake_admission: Arc<HandshakeAdmission>,
    ) -> Result<Self> {
        let certificate = generate_node_certificate()?;
        let client_certificate = generate_client_certificate()?;
        let server_config = build_server_config(&certificate)?;
        let endpoint = quinn::Endpoint::server(server_config, bind_addr)
            .context("无法创建 QUIC P2P 直连端点")?;
        Ok(Self {
            endpoint,
            certificate,
            client_certificate,
            active_peers: Arc::new(RwLock::new(HashMap::new())),
            active_streams: Arc::new(RwLock::new(HashMap::new())),
            handshake_admission,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.endpoint.local_addr().context("无法获取本地 QUIC 地址")
    }

    pub fn certificate(&self) -> &QuicCertificate {
        &self.certificate
    }

    /// Snapshot admission pressure without exposing certificate or ticket data.
    pub fn handshake_admission_metrics(&self) -> HandshakeAdmissionMetrics {
        self.handshake_admission.metrics(Instant::now())
    }

    pub async fn connect_peer(
        &self,
        peer_ip: Ipv6Addr,
        remote_addr: SocketAddr,
        expected_pin: [u8; 32],
    ) -> Result<quinn::Connection> {
        let client_config =
            build_authenticated_client_config(expected_pin, &self.client_certificate)?;
        let mut client_endpoint = self.endpoint.clone();
        client_endpoint.set_default_client_config(client_config);

        let connection = client_endpoint
            .connect(remote_addr, "fuckipv6.local")
            .with_context(|| format!("发起 P2P QUIC 直连失败: {remote_addr}"))?
            .await
            .with_context(|| format!("P2P QUIC 握手失败: {remote_addr}"))?;

        self.active_streams.write().await.remove(&peer_ip);
        self.active_peers
            .write()
            .await
            .insert(peer_ip, connection.clone());
        tracing::info!("P2P QUIC 直连已建立: {} -> {}", peer_ip, remote_addr);
        Ok(connection)
    }

    pub async fn send_packet(&self, peer_ip: &Ipv6Addr, payload: &[u8]) -> Result<()> {
        let conn = {
            let peers = self.active_peers.read().await;
            peers.get(peer_ip).cloned()
        };

        let Some(connection) = conn else {
            anyhow::bail!("No active QUIC P2P connection to {}", peer_ip);
        };

        // Data packets share one bidirectional stream per peer. Keeping the
        // stream open avoids a stream setup round-trip for every media frame
        // and, more importantly, gives control-plane takeovers a stable data
        // path that is independent of signaling session replacement.
        let stream_slot = {
            let mut streams = self.active_streams.write().await;
            streams
                .entry(*peer_ip)
                .or_insert_with(|| Arc::new(Mutex::new(None)))
                .clone()
        };
        let mut stream = stream_slot.lock().await;
        if stream.is_none() {
            let (send, _recv) = connection
                .open_bi()
                .await
                .context("无法打开 P2P QUIC 发送流")?;
            *stream = Some(send);
        }

        let frame = QuicFrame {
            stream_id: 1,
            payload: payload.to_vec(),
        };
        let Some(send) = stream.as_mut() else {
            anyhow::bail!("P2P QUIC 发送流状态无效");
        };
        if let Err(error) = write_quic_frame(send, &frame).await {
            *stream = None;
            return Err(error);
        }
        Ok(())
    }

    pub async fn has_peer(&self, peer_ip: &Ipv6Addr) -> bool {
        let peers = self.active_peers.read().await;
        if let Some(conn) = peers.get(peer_ip) {
            conn.close_reason().is_none()
        } else {
            false
        }
    }

    pub fn spawn_incoming_listener(
        &self,
        incoming_tx: mpsc::UnboundedSender<(Ipv6Addr, Vec<u8>)>,
        default_peer_ip: Option<Ipv6Addr>,
    ) -> tokio::task::JoinHandle<()> {
        let endpoint = self.endpoint.clone();
        let admission = self.handshake_admission.clone();
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let source = incoming.remote_address().ip();
                let now = Instant::now();
                let mut permit = match admission.try_reserve_source(source, now) {
                    Ok(permit) => permit,
                    Err(error) => {
                        let metrics = admission.metrics(now);
                        tracing::warn!(
                            %source,
                            %error,
                            active = metrics.active_reservations,
                            rejected = metrics.rejected_total(),
                            "QUIC 握手准入已拒绝"
                        );
                        incoming.refuse();
                        continue;
                    }
                };
                let tx = incoming_tx.clone();
                let task_admission = admission.clone();
                tokio::spawn(async move {
                    let Ok(connection) = incoming.await else {
                        return;
                    };
                    let identity = match authenticated_peer_identity(&connection) {
                        Ok(identity) => identity,
                        Err(error) => {
                            connection.close(0u32.into(), b"invalid peer identity");
                            tracing::warn!(%source, %error, "QUIC 客户端身份提取失败");
                            return;
                        }
                    };
                    if let Err(error) = permit.bind_identity(identity, Instant::now()) {
                        let metrics = task_admission.metrics(Instant::now());
                        connection.close(0u32.into(), b"handshake admission rejected");
                        tracing::warn!(
                            %source,
                            %error,
                            active = metrics.active_reservations,
                            rejected = metrics.rejected_total(),
                            "QUIC 客户端身份准入已拒绝"
                        );
                        return;
                    }
                    drop(permit);

                    loop {
                        let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                            break;
                        };
                        let tx = tx.clone();
                        tokio::spawn(async move {
                            while let Ok(frame) = recv_frame(&mut recv).await {
                                let src_ip = default_peer_ip.unwrap_or(Ipv6Addr::UNSPECIFIED);
                                if tx.send((src_ip, frame.payload)).is_err() {
                                    break;
                                }
                            }
                            let _ = send.finish();
                        });
                    }
                });
            }
        })
    }
}

fn authenticated_peer_identity(connection: &quinn::Connection) -> Result<AdmissionIdentity> {
    let peer_identity = connection
        .peer_identity()
        .context("QUIC 连接缺少客户端证书身份")?;
    let certificates = peer_identity
        .downcast::<Vec<quinn::rustls::pki_types::CertificateDer<'static>>>()
        .map_err(|_| anyhow::anyhow!("QUIC 客户端证书身份类型无效"))?;
    if certificates.len() != 1 {
        anyhow::bail!(
            "QUIC 客户端证书链必须恰好包含一个终端证书，实际为 {}",
            certificates.len()
        );
    }
    let public_key = fuckipv6_common::ed25519_public_key_from_certificate(&certificates[0])
        .context("无法从 QUIC 客户端证书提取 Ed25519 公钥")?;
    let verifying_key = VerifyingKey::from_bytes(&public_key)
        .context("QUIC 客户端证书公钥不是有效 Ed25519 身份")?;
    Ok(identity_id(&verifying_key))
}
