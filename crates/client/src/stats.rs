use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

pub trait ToIpAddr {
    fn to_ip_addr(&self) -> IpAddr;
}

impl ToIpAddr for IpAddr {
    fn to_ip_addr(&self) -> IpAddr {
        *self
    }
}

impl ToIpAddr for &IpAddr {
    fn to_ip_addr(&self) -> IpAddr {
        **self
    }
}

impl ToIpAddr for Ipv6Addr {
    fn to_ip_addr(&self) -> IpAddr {
        IpAddr::V6(*self)
    }
}

impl ToIpAddr for &Ipv6Addr {
    fn to_ip_addr(&self) -> IpAddr {
        IpAddr::V6(**self)
    }
}

impl ToIpAddr for std::net::Ipv4Addr {
    fn to_ip_addr(&self) -> IpAddr {
        IpAddr::V4(*self)
    }
}

impl ToIpAddr for &std::net::Ipv4Addr {
    fn to_ip_addr(&self) -> IpAddr {
        IpAddr::V4(**self)
    }
}

/// Counter-only state used by the data plane. Updates are independent atomics,
/// so packet accounting never takes the global statistics write lock.
struct GlobalCounters {
    start_time: Option<Instant>,
    tun_rx_packets: AtomicU64,
    tun_rx_bytes: AtomicU64,
    tun_tx_packets: AtomicU64,
    tun_tx_bytes: AtomicU64,
    p2p_rx_packets: AtomicU64,
    p2p_rx_bytes: AtomicU64,
    p2p_tx_packets: AtomicU64,
    p2p_tx_bytes: AtomicU64,
    tun_read_errors: AtomicU64,
    tun_device_write_errors: AtomicU64,
    tun_write_queue_drops: AtomicU64,
    p2p_send_errors: AtomicU64,
    p2p_recv_errors: AtomicU64,
    outbound_queue_full: AtomicU64,
    relay_attempts: AtomicU64,
    signaling_messages_sent: AtomicU64,
    signaling_messages_received: AtomicU64,
    signaling_reconnects: AtomicU64,
}

impl GlobalCounters {
    fn new() -> Self {
        Self {
            start_time: Some(Instant::now()),
            tun_rx_packets: AtomicU64::new(0),
            tun_rx_bytes: AtomicU64::new(0),
            tun_tx_packets: AtomicU64::new(0),
            tun_tx_bytes: AtomicU64::new(0),
            p2p_rx_packets: AtomicU64::new(0),
            p2p_rx_bytes: AtomicU64::new(0),
            p2p_tx_packets: AtomicU64::new(0),
            p2p_tx_bytes: AtomicU64::new(0),
            tun_read_errors: AtomicU64::new(0),
            tun_device_write_errors: AtomicU64::new(0),
            tun_write_queue_drops: AtomicU64::new(0),
            p2p_send_errors: AtomicU64::new(0),
            p2p_recv_errors: AtomicU64::new(0),
            outbound_queue_full: AtomicU64::new(0),
            relay_attempts: AtomicU64::new(0),
            signaling_messages_sent: AtomicU64::new(0),
            signaling_messages_received: AtomicU64::new(0),
            signaling_reconnects: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> GlobalStats {
        let tun_device_write_errors = self.tun_device_write_errors.load(Ordering::Relaxed);
        let tun_write_queue_drops = self.tun_write_queue_drops.load(Ordering::Relaxed);
        GlobalStats {
            start_time: self.start_time,
            tun_rx_packets: self.tun_rx_packets.load(Ordering::Relaxed),
            tun_rx_bytes: self.tun_rx_bytes.load(Ordering::Relaxed),
            tun_tx_packets: self.tun_tx_packets.load(Ordering::Relaxed),
            tun_tx_bytes: self.tun_tx_bytes.load(Ordering::Relaxed),
            p2p_rx_packets: self.p2p_rx_packets.load(Ordering::Relaxed),
            p2p_rx_bytes: self.p2p_rx_bytes.load(Ordering::Relaxed),
            p2p_tx_packets: self.p2p_tx_packets.load(Ordering::Relaxed),
            p2p_tx_bytes: self.p2p_tx_bytes.load(Ordering::Relaxed),
            tun_read_errors: self.tun_read_errors.load(Ordering::Relaxed),
            tun_write_errors: tun_device_write_errors.saturating_add(tun_write_queue_drops),
            tun_write_queue_drops,
            p2p_send_errors: self.p2p_send_errors.load(Ordering::Relaxed),
            p2p_recv_errors: self.p2p_recv_errors.load(Ordering::Relaxed),
            outbound_queue_full: self.outbound_queue_full.load(Ordering::Relaxed),
            relay_attempts: self.relay_attempts.load(Ordering::Relaxed),
            signaling_messages_sent: self.signaling_messages_sent.load(Ordering::Relaxed),
            signaling_messages_received: self.signaling_messages_received.load(Ordering::Relaxed),
            signaling_reconnects: self.signaling_reconnects.load(Ordering::Relaxed),
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum PeerTrafficPath {
    Direct,
    Relay,
}

struct PeerCounters {
    last_tx_path: AtomicU64,
    last_activity_micros: AtomicU64,
    tx_packets: AtomicU64,
    tx_bytes: AtomicU64,
    rx_packets: AtomicU64,
    rx_bytes: AtomicU64,
    rtt_us: AtomicU64,
    loss_rate: AtomicU32,
}

impl PeerCounters {
    const NO_RTT: u64 = u64::MAX;

    fn new() -> Self {
        Self {
            last_tx_path: AtomicU64::new(0),
            last_activity_micros: AtomicU64::new(0),
            tx_packets: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            rtt_us: AtomicU64::new(Self::NO_RTT),
            loss_rate: AtomicU32::new(0.0f32.to_bits()),
        }
    }

    fn snapshot(&self, start_time: Option<Instant>) -> PeerStats {
        let activity_micros = self.last_activity_micros.load(Ordering::Relaxed);
        let last_activity = start_time
            .and_then(|start| start.checked_add(Duration::from_micros(activity_micros)))
            .unwrap_or_else(Instant::now);
        let rtt_us = self.rtt_us.load(Ordering::Relaxed);
        let observation = self.last_tx_path.load(Ordering::Relaxed);
        let last_tx_path = start_time
            .filter(|start| {
                observation != 0
                    && start
                        .elapsed()
                        .as_micros()
                        .saturating_sub(u128::from((observation >> 1) - 1))
                        <= 30_000_000
            })
            .map(|_| {
                if observation & 1 == 0 {
                    PeerTrafficPath::Direct
                } else {
                    PeerTrafficPath::Relay
                }
            });
        PeerStats {
            last_tx_path,
            last_activity,
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            rtt_us: (rtt_us != Self::NO_RTT).then_some(rtt_us),
            loss_rate: f32::from_bits(self.loss_rate.load(Ordering::Relaxed)),
        }
    }
}

/// 性能统计收集器
#[derive(Clone)]
pub struct StatsCollector {
    global: Arc<GlobalCounters>,
    peers: Arc<RwLock<HashMap<IpAddr, Arc<PeerCounters>>>>,
    flows: Arc<Mutex<HashMap<(IpAddr, IpAddr, u8), TrafficConnection>>>,
}

/// Traffic observed at the network interface, grouped by address pair and protocol.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct TrafficConnection {
    pub source_ip: IpAddr,
    pub destination_ip: IpAddr,
    pub protocol: u8,
    pub bytes: u64,
    pub last_seen_unix_ms: u64,
}

fn normalized_flow_key(source: IpAddr, destination: IpAddr, protocol: u8) -> (IpAddr, IpAddr, u8) {
    if source <= destination {
        (source, destination, protocol)
    } else {
        (destination, source, protocol)
    }
}

pub(crate) fn packet_addresses(packet: &[u8]) -> Option<(IpAddr, IpAddr, u8)> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20
            && usize::from(packet[0] & 15) * 4 >= 20
            && usize::from(packet[0] & 15) * 4 <= packet.len() =>
        {
            Some((
                Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?).into(),
                Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?).into(),
                packet[9],
            ))
        }
        6 if packet.len() >= 40 => {
            let source = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?);
            let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?);
            let mut protocol = packet[6];
            let mut offset = 40;
            while matches!(protocol, 0 | 43 | 44 | 51 | 60) {
                let header = packet.get(offset..offset + 2)?;
                let length = match protocol {
                    44 => 8,
                    51 => (usize::from(header[1]) + 2) * 4,
                    _ => (usize::from(header[1]) + 1) * 8,
                };
                protocol = header[0];
                offset += length;
                if offset > packet.len() {
                    return None;
                }
            }
            Some((source.into(), destination.into(), protocol))
        }
        _ => None,
    }
}

/// 全局统计信息
#[derive(Debug, Clone, Default)]
pub struct GlobalStats {
    /// 启动时间
    pub start_time: Option<Instant>,

    /// TUN设备统计
    pub tun_rx_packets: u64,
    pub tun_rx_bytes: u64,
    pub tun_tx_packets: u64,
    pub tun_tx_bytes: u64,

    /// P2P网络统计
    pub p2p_rx_packets: u64,
    pub p2p_rx_bytes: u64,
    pub p2p_tx_packets: u64,
    pub p2p_tx_bytes: u64,

    /// 错误计数
    pub tun_read_errors: u64,
    pub tun_write_errors: u64,
    pub tun_write_queue_drops: u64,
    pub p2p_send_errors: u64,
    pub p2p_recv_errors: u64,
    pub outbound_queue_full: u64,
    pub relay_attempts: u64,

    /// 信令统计
    pub signaling_messages_sent: u64,
    pub signaling_messages_received: u64,
    pub signaling_reconnects: u64,
}

/// 单个对等节点的统计信息
#[derive(Debug, Clone)]
pub struct PeerStats {
    pub last_tx_path: Option<PeerTrafficPath>,
    /// 最后活跃时间
    pub last_activity: Instant,

    /// 发送统计
    pub tx_packets: u64,
    pub tx_bytes: u64,

    /// 接收统计
    pub rx_packets: u64,
    pub rx_bytes: u64,

    /// 往返时延 (RTT)
    pub rtt_us: Option<u64>,

    /// 丢包率 (0.0 - 1.0)
    pub loss_rate: f32,
}

impl StatsCollector {
    pub fn new() -> Self {
        Self {
            global: Arc::new(GlobalCounters::new()),
            peers: Arc::new(RwLock::new(HashMap::new())),
            flows: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub(crate) fn record_connections<'a>(&self, packets: impl IntoIterator<Item = &'a [u8]>) {
        let observations: Vec<_> = packets
            .into_iter()
            .filter_map(|packet| {
                packet_addresses(packet).map(|addresses| (addresses, packet.len() as u64))
            })
            .collect();
        self.record_connection_observations(observations);
    }

    pub(crate) fn record_connection_observations(
        &self,
        mut observations: Vec<((IpAddr, IpAddr, u8), u64)>,
    ) {
        if observations.is_empty() {
            return;
        }

        // Packets of the same flow commonly arrive in runs. Merge adjacent
        // observations before taking the shared lock, keeping the first
        // packet's direction and requiring only one pass through the batch.
        let mut runs = 1;
        let (source, destination, protocol) = observations[0].0;
        let mut last_key = normalized_flow_key(source, destination, protocol);
        for index in 1..observations.len() {
            let ((source, destination, protocol), bytes) = observations[index];
            let key = normalized_flow_key(source, destination, protocol);
            if key == last_key {
                let total = &mut observations[runs - 1].1;
                *total = total.saturating_add(bytes);
            } else {
                observations[runs] = observations[index];
                last_key = key;
                runs += 1;
            }
        }
        observations.truncate(runs);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let mut flows = self.flows.lock().unwrap_or_else(|error| error.into_inner());
        for ((source, destination, protocol), bytes) in observations {
            let key = normalized_flow_key(source, destination, protocol);
            if let Some(flow) = flows.get_mut(&key) {
                flow.bytes = flow.bytes.saturating_add(bytes);
                flow.last_seen_unix_ms = flow.last_seen_unix_ms.max(now);
                continue;
            }
            if flows.len() >= 1024 {
                if let Some(oldest) = flows
                    .iter()
                    .min_by_key(|(_, flow)| flow.last_seen_unix_ms)
                    .map(|(key, _)| *key)
                {
                    flows.remove(&oldest);
                }
            }
            flows.insert(
                key,
                TrafficConnection {
                    source_ip: source,
                    destination_ip: destination,
                    protocol,
                    bytes,
                    last_seen_unix_ms: now,
                },
            );
        }
    }

    pub(crate) fn connections(&self) -> Vec<TrafficConnection> {
        let mut connections: Vec<_> = self
            .flows
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .values()
            .cloned()
            .collect();
        connections.sort_by_key(|connection| std::cmp::Reverse(connection.last_seen_unix_ms));
        connections
    }

    pub(crate) fn record_tun_rx_batch(&self, packets: u64, bytes: usize) {
        self.global
            .tun_rx_packets
            .fetch_add(packets, Ordering::Relaxed);
        self.global
            .tun_rx_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(crate) fn record_tun_tx_batch(&self, packets: u64, bytes: usize) {
        self.global
            .tun_tx_packets
            .fetch_add(packets, Ordering::Relaxed);
        self.global
            .tun_tx_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub async fn record_p2p_rx(&self, peer_ip: impl Into<IpAddr>, bytes: usize) {
        self.record_p2p_rx_batch(peer_ip.into(), 1, bytes).await;
    }

    pub(crate) async fn record_p2p_rx_batch(&self, peer_ip: IpAddr, packets: u64, bytes: usize) {
        self.global
            .p2p_rx_packets
            .fetch_add(packets, Ordering::Relaxed);
        self.global
            .p2p_rx_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
        let peer = self.peer_counters(peer_ip).await;
        peer.rx_packets.fetch_add(packets, Ordering::Relaxed);
        peer.rx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        self.record_peer_activity(&peer);
    }

    pub async fn record_p2p_tx(&self, peer_ip: impl Into<IpAddr>, bytes: usize) {
        self.record_p2p_tx_batch(peer_ip.into(), 1, bytes).await;
    }

    pub(crate) async fn record_p2p_tx_batch(&self, peer_ip: IpAddr, packets: u64, bytes: usize) {
        self.record_tx(peer_ip, packets, bytes, PeerTrafficPath::Direct)
            .await;
    }

    pub async fn record_relay_tx(&self, peer_ip: impl Into<IpAddr>, bytes: usize) {
        self.record_tx(peer_ip.into(), 1, bytes, PeerTrafficPath::Relay)
            .await;
    }

    async fn record_tx(&self, peer_ip: IpAddr, packets: u64, bytes: usize, path: PeerTrafficPath) {
        self.global
            .p2p_tx_packets
            .fetch_add(packets, Ordering::Relaxed);
        self.global
            .p2p_tx_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);

        let peer = self.peer_counters(peer_ip).await;
        peer.tx_packets.fetch_add(packets, Ordering::Relaxed);
        peer.tx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        if let Some(start) = self.global.start_time {
            let elapsed = start.elapsed().as_micros() as u64;
            Self::record_peer_activity_at(&peer, elapsed);
            let packed = ((elapsed + 1) << 1) | u64::from(path == PeerTrafficPath::Relay);
            peer.last_tx_path.fetch_max(packed, Ordering::Relaxed);
        }
    }

    /// 记录TUN读取错误
    pub async fn record_tun_read_error(&self) {
        self.global.tun_read_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_tun_device_write_errors(&self, count: u64) {
        self.global
            .tun_device_write_errors
            .fetch_add(count, Ordering::Relaxed);
    }

    pub(crate) fn record_tun_write_queue_drops(&self, count: u64) {
        self.global
            .tun_write_queue_drops
            .fetch_add(count, Ordering::Relaxed);
    }

    /// 记录P2P发送错误
    pub async fn record_p2p_send_error(&self) {
        self.global.p2p_send_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_outbound_queue_full(&self) {
        self.global
            .outbound_queue_full
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_relay_attempt(&self) {
        self.global.relay_attempts.fetch_add(1, Ordering::Relaxed);
    }

    /// 记录信令消息发送
    pub async fn record_signaling_sent(&self) {
        self.global
            .signaling_messages_sent
            .fetch_add(1, Ordering::Relaxed);
    }

    /// 记录信令消息接收
    pub async fn record_signaling_received(&self) {
        self.global
            .signaling_messages_received
            .fetch_add(1, Ordering::Relaxed);
    }

    /// 记录信令重连
    pub async fn record_signaling_reconnect(&self) {
        self.global
            .signaling_reconnects
            .fetch_add(1, Ordering::Relaxed);
    }

    /// 获取全局统计信息
    pub async fn get_global_stats(&self) -> GlobalStats {
        self.global.snapshot()
    }

    /// 获取单个对等节点统计信息
    pub async fn get_peer_stat(&self, peer_ip: impl ToIpAddr) -> Option<PeerStats> {
        let counters = {
            let peers = self.peers.read().await;
            peers.get(&peer_ip.to_ip_addr()).cloned()
        }?;
        Some(counters.snapshot(self.global.start_time))
    }

    /// 移除对等节点统计信息
    pub async fn remove_peer(&self, peer_ip: impl ToIpAddr) {
        self.peers.write().await.remove(&peer_ip.to_ip_addr());
    }

    /// 获取运行时长
    pub async fn get_uptime(&self) -> Option<Duration> {
        self.global.start_time.map(|start| start.elapsed())
    }

    async fn peer_counters(&self, peer_ip: IpAddr) -> Arc<PeerCounters> {
        let existing = {
            let peers = self.peers.read().await;
            peers.get(&peer_ip).cloned()
        };
        if let Some(counters) = existing {
            return counters;
        }

        let mut peers = self.peers.write().await;
        peers
            .entry(peer_ip)
            .or_insert_with(|| Arc::new(PeerCounters::new()))
            .clone()
    }

    fn record_peer_activity(&self, peer: &PeerCounters) {
        let Some(start_time) = self.global.start_time else {
            return;
        };
        let elapsed = start_time.elapsed().as_micros();
        let elapsed = u64::try_from(elapsed).unwrap_or(u64::MAX);
        Self::record_peer_activity_at(peer, elapsed);
    }

    fn record_peer_activity_at(peer: &PeerCounters, elapsed_micros: u64) {
        // Concurrent packet paths can observe timestamps out of order. Keep the
        // newest observation instead of letting an older task overwrite it.
        peer.last_activity_micros
            .fetch_max(elapsed_micros, Ordering::Relaxed);
    }
}

impl Default for StatsCollector {
    fn default() -> Self {
        Self::new()
    }
}
