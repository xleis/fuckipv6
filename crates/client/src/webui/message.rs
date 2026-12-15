//! Node-to-node messaging over each network's encrypted TUN. Every online
//! network keeps one hub on the node: it listens on the network's TUN address
//! and links to the other members so browsers can exchange text, voice and
//! screen frames without a public server. Text is buffered in memory while no
//! browser is attached and is never written to disk.
use super::*;
use crate::node::{NodeControlHealth, NodeNetworkStatus};
use anyhow::ensure;
use futures::{SinkExt, StreamExt};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::ErrorKind;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::OnceLock;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedReadHalf;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{broadcast, mpsc, watch, Mutex, RwLock};
use tokio::task::JoinHandle;
use tokio::time::{interval, sleep, timeout};

const PORT: u16 = 41967;
const MAX_FRAME: usize = 256 * 1024;
const MAX_TEXT: usize = 4096;
const MAX_AUDIO: usize = 8192;
const MAX_TO: usize = 128;
const MAX_HELLO: usize = 256;
const TEXT_ID_LEN: usize = 16;
const PENDING_LIMIT: usize = 512;
const CONTROL_CAPACITY: usize = 1024;
const MEDIA_CAPACITY: usize = 128;
const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(10);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(3);
const TCP_KEEPALIVE_RETRIES: u32 = 3;

fn configure_keepalive(stream: &TcpStream) -> Result<()> {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_IDLE)
        .with_interval(TCP_KEEPALIVE_INTERVAL)
        .with_retries(TCP_KEEPALIVE_RETRIES);
    socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive)?;
    Ok(())
}
const LINK_CAPACITY: usize = 256;
const OUTBOX_LIMIT: usize = 256;

// Frame kinds on both browser sockets and node links.
const KIND_TEXT: u8 = 1;
const KIND_VOICE_JOIN: u8 = 2;
const KIND_VOICE_LEAVE: u8 = 3;
const KIND_AUDIO: u8 = 4;
const KIND_SCREEN_START: u8 = 5;
const KIND_SCREEN_FRAME: u8 = 6;
const KIND_SCREEN_STOP: u8 = 7;
const KIND_TYPING: u8 = 8;

#[derive(Deserialize)]
pub(super) struct StreamTarget {
    network: String,
}

#[derive(Clone, PartialEq, Eq)]
struct Identity {
    device: String,
    local: IpAddr,
    network_id: String,
    network_name: String,
    self_id: String,
}

#[derive(Clone)]
struct PeerRoute {
    peer_id: String,
    ip: IpAddr,
}

#[derive(Clone)]
enum ControlEvent {
    Frame(Arc<[u8]>),
    Presence(Vec<String>),
    Ack { id: String, peers: Vec<String> },
}

struct Link {
    generation: u64,
    tx: mpsc::Sender<Arc<[u8]>>,
    reader: JoinHandle<()>,
}

struct Hub {
    identity: watch::Sender<Option<Identity>>,
    peers: RwLock<Vec<PeerRoute>>,
    links: Mutex<HashMap<String, Link>>,
    dialing: Mutex<HashSet<String>>,
    control: broadcast::Sender<ControlEvent>,
    media: broadcast::Sender<Arc<[u8]>>,
    pending: Mutex<VecDeque<Arc<[u8]>>>,
    outbox: Mutex<VecDeque<Arc<[u8]>>>,
    subscribers: AtomicUsize,
    generation: AtomicU64,
    shutdown: watch::Sender<bool>,
}

impl Hub {
    fn new() -> Arc<Self> {
        let (identity, _) = watch::channel(None);
        let (control, _) = broadcast::channel(CONTROL_CAPACITY);
        let (media, _) = broadcast::channel(MEDIA_CAPACITY);
        let (shutdown, _) = watch::channel(false);
        Arc::new(Self {
            identity,
            peers: RwLock::new(Vec::new()),
            links: Mutex::new(HashMap::new()),
            dialing: Mutex::new(HashSet::new()),
            control,
            media,
            pending: Mutex::new(VecDeque::new()),
            outbox: Mutex::new(VecDeque::new()),
            subscribers: AtomicUsize::new(0),
            generation: AtomicU64::new(0),
            shutdown,
        })
    }

    fn start(self: &Arc<Self>) {
        tokio::spawn(accept_loop(self.clone()));
        tokio::spawn(dial_loop(self.clone()));
    }

    async fn update(self: &Arc<Self>, identity: Option<Identity>, peers: Vec<PeerRoute>) {
        let changed = self.identity.borrow().as_ref() != identity.as_ref();
        *self.peers.write().await = peers;
        if !changed {
            return;
        }
        let old: Vec<Link> = {
            let mut links = self.links.lock().await;
            links.drain().map(|(_, link)| link).collect()
        };
        for link in old {
            link.reader.abort();
        }
        let _ = self.identity.send(identity);
        self.publish_presence().await;
    }

    async fn shutdown(self: &Arc<Self>) {
        let _ = self.shutdown.send(true);
        let _ = self.identity.send(None);
        let old: Vec<Link> = {
            let mut links = self.links.lock().await;
            links.drain().map(|(_, link)| link).collect()
        };
        for link in old {
            link.reader.abort();
        }
    }

    async fn register(self: &Arc<Self>, peer_id: String, stream: TcpStream) {
        let generation = self.generation.fetch_add(1, Ordering::Relaxed) + 1;
        let (mut reader, mut writer) = stream.into_split();
        let (tx, mut rx) = mpsc::channel::<Arc<[u8]>>(LINK_CAPACITY);
        tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if writer.write_u32(frame.len() as u32).await.is_err() {
                    break;
                }
                if writer.write_all(&frame).await.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown().await;
        });
        let hub = self.clone();
        let peer = peer_id.clone();
        let reader_task = tokio::spawn(async move {
            while let Ok(Some(frame)) = read_frame(&mut reader).await {
                hub.forward_from_peer(&peer, frame).await;
            }
            let removed = {
                let mut links = hub.links.lock().await;
                if links.get(&peer).is_some_and(|link| link.generation == generation) {
                    links.remove(&peer);
                    true
                } else {
                    false
                }
            };
            if removed {
                hub.publish_presence().await;
            }
        });
        let old = {
            let mut links = self.links.lock().await;
            links.insert(
                peer_id,
                Link {
                    generation,
                    tx,
                    reader: reader_task,
                },
            )
        };
        if let Some(old) = old {
            old.reader.abort();
        }
        self.publish_presence().await;
        self.flush_outbox().await;
    }

    async fn publish_presence(self: &Arc<Self>) {
        let mut online: Vec<String> = self.links.lock().await.keys().cloned().collect();
        online.sort();
        let _ = self.control.send(ControlEvent::Presence(online));
    }

    async fn forward_from_peer(self: &Arc<Self>, peer: &str, frame: Vec<u8>) {
        let Some((kind, to, payload)) = parse_wire_frame(&frame) else {
            return;
        };
        if !valid_payload(kind, payload) {
            return;
        }
        let scope = u8::from(!to.is_empty());
        let out: Arc<[u8]> = Arc::from(with_from(kind, peer, scope, payload));
        match kind {
            KIND_TEXT => {
                let mut pending = self.pending.lock().await;
                if self.subscribers.load(Ordering::SeqCst) == 0 {
                    if pending.len() >= PENDING_LIMIT {
                        pending.pop_front();
                    }
                    pending.push_back(out);
                    // A browser may have subscribed between the check and the
                    // enqueue and already drained an empty queue.
                    if self.subscribers.load(Ordering::SeqCst) == 0 {
                        return;
                    }
                    let drained: Vec<_> = pending.drain(..).collect();
                    drop(pending);
                    for frame in drained {
                        let _ = self.control.send(ControlEvent::Frame(frame));
                    }
                } else {
                    drop(pending);
                    let _ = self.control.send(ControlEvent::Frame(out));
                }
            }
            KIND_AUDIO | KIND_SCREEN_FRAME => {
                let _ = self.media.send(out);
            }
            _ => {
                let _ = self.control.send(ControlEvent::Frame(out));
            }
        }
    }

    async fn dispatch(self: &Arc<Self>, data: &[u8]) {
        let Some((kind, to, payload)) = parse_browser_frame(data) else {
            return;
        };
        if !valid_payload(kind, payload) {
            return;
        }
        let targets: Vec<String> = if to.is_empty() {
            self.links.lock().await.keys().cloned().collect()
        } else {
            if !self.peers.read().await.iter().any(|p| p.peer_id == to) {
                return;
            }
            vec![to.to_string()]
        };
        let wire: Arc<[u8]> = Arc::from(data);
        // Texts composed before the peer link is up are kept here and flushed
        // as soon as a link registers, instead of being dropped silently.
        if kind == KIND_TEXT && targets.is_empty() {
            let mut outbox = self.outbox.lock().await;
            if outbox.len() >= OUTBOX_LIMIT {
                outbox.pop_front();
            }
            outbox.push_back(wire);
            return;
        }
        let mut delivered = Vec::new();
        for target in &targets {
            let tx = self.links.lock().await.get(target).map(|link| link.tx.clone());
            let Some(tx) = tx else {
                continue;
            };
            if tx.try_send(wire.clone()).is_ok() {
                delivered.push(target.clone());
            }
        }
        if kind == KIND_TEXT {
            let id = String::from_utf8_lossy(&payload[..TEXT_ID_LEN]).into_owned();
            let _ = self.control.send(ControlEvent::Ack {
                id,
                peers: delivered,
            });
        }
    }

    async fn flush_outbox(self: &Arc<Self>) {
        let frames: Vec<Arc<[u8]>> = {
            let mut outbox = self.outbox.lock().await;
            if outbox.is_empty() {
                return;
            }
            outbox.drain(..).collect()
        };
        let links: Vec<(String, mpsc::Sender<Arc<[u8]>>)> = {
            let links = self.links.lock().await;
            links
                .iter()
                .map(|(peer, link)| (peer.clone(), link.tx.clone()))
                .collect()
        };
        let mut keep: Vec<Arc<[u8]>> = Vec::new();
        for wire in frames {
            let Some((kind, to, payload)) = parse_browser_frame(&wire) else {
                continue;
            };
            let mut delivered = Vec::new();
            for (target, tx) in &links {
                if !to.is_empty() && to != target.as_str() {
                    continue;
                }
                if tx.try_send(wire.clone()).is_ok() {
                    delivered.push(target.clone());
                }
            }
            if kind == KIND_TEXT && !delivered.is_empty() {
                let id = String::from_utf8_lossy(&payload[..TEXT_ID_LEN]).into_owned();
                let _ = self.control.send(ControlEvent::Ack {
                    id,
                    peers: delivered,
                });
            } else if delivered.is_empty() {
                keep.push(wire);
            }
        }
        if !keep.is_empty() {
            let mut outbox = self.outbox.lock().await;
            for wire in keep.into_iter().rev() {
                outbox.push_front(wire);
            }
        }
    }
}

static REGISTRY: OnceLock<Mutex<HashMap<String, Arc<Hub>>>> = OnceLock::new();

fn registry() -> &'static Mutex<HashMap<String, Arc<Hub>>> {
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Keep one hub per online network for the lifetime of the service. The
/// browser only ever attaches to a hub; it cannot pick a host or interface.
pub(super) fn spawn_supervisor(ctrl: Arc<AppController>) {
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.set(()).is_err() {
        return;
    }
    tokio::spawn(async move {
        loop {
            let snapshot = ctrl.node_snapshot().await.ok();
            let mut desired: HashMap<String, (Identity, Vec<PeerRoute>)> = HashMap::new();
            if let Some(s) = snapshot {
                if s.control_health != NodeControlHealth::Unavailable {
                    for net in s
                        .networks
                        .iter()
                        .filter(|n| n.status == NodeNetworkStatus::Online)
                    {
                        let Some(membership) = s.memberships.iter().find(|m| {
                            m.network_name == net.name
                                && m.state == fuckipv6_common::domain::MembershipState::Active
                        }) else {
                            continue;
                        };
                        let local = match (net.assigned_ipv4, net.assigned_ipv6) {
                            (Some(v4), _) => IpAddr::V4(v4),
                            (None, Some(v6)) => IpAddr::V6(v6),
                            _ => continue,
                        };
                        if local.is_loopback() || local.is_unspecified() || local.is_multicast() {
                            continue;
                        }
                        let identity = Identity {
                            device: net.tun_name.clone(),
                            local,
                            network_id: membership.network_id.clone(),
                            network_name: net.name.clone(),
                            self_id: membership
                                .node_id
                                .strip_prefix("node_")
                                .unwrap_or(&membership.node_id)
                                .to_string(),
                        };
                        let mut peers: Vec<PeerRoute> = s
                            .peers
                            .iter()
                            .filter_map(|p| {
                                if !p.online
                                    || p.network_name != net.name
                                    || p.peer_id == membership.node_id
                                {
                                    return None;
                                }
                                let ip = match (local, p.virtual_ipv4) {
                                    (IpAddr::V4(_), Some(v4)) => IpAddr::V4(v4),
                                    (IpAddr::V6(_), _) => IpAddr::V6(p.virtual_ipv6),
                                    _ => return None,
                                };
                                if ip == local
                                    || ip.is_loopback()
                                    || ip.is_unspecified()
                                    || ip.is_multicast()
                                {
                                    return None;
                                }
                                Some(PeerRoute {
                                    peer_id: p.peer_id.clone(),
                                    ip,
                                })
                            })
                            .collect();
                        peers.sort_by(|a, b| a.peer_id.cmp(&b.peer_id));
                        desired.insert(net.name.clone(), (identity, peers));
                    }
                }
            }
            let mut to_shutdown = Vec::new();
            let mut to_update = Vec::new();
            {
                let mut map = registry().lock().await;
                let stale: Vec<String> = map
                    .keys()
                    .filter(|name| !desired.contains_key(*name))
                    .cloned()
                    .collect();
                for name in stale {
                    if let Some(hub) = map.remove(&name) {
                        to_shutdown.push(hub);
                    }
                }
                for (name, (identity, peers)) in desired {
                    let hub = map
                        .entry(name.clone())
                        .or_insert_with(|| {
                            let hub = Hub::new();
                            hub.start();
                            hub
                        })
                        .clone();
                    to_update.push((hub, Some(identity), peers));
                }
            }
            for hub in to_shutdown {
                hub.shutdown().await;
            }
            for (hub, identity, peers) in to_update {
                hub.update(identity, peers).await;
            }
            sleep(Duration::from_secs(2)).await;
        }
    });
}

pub(super) async fn stream(
    State(ctrl): State<Arc<AppController>>,
    Query(target): Query<StreamTarget>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if !same_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if target.network.is_empty() || target.network.len() > 128 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let existing = registry().lock().await.get(&target.network).cloned();
    let hub = match existing {
        Some(hub) => hub,
        None => {
            let online = ctrl.node_snapshot().await.ok().is_some_and(|s| {
                s.networks.iter().any(|n| {
                    n.name == target.network && n.status == NodeNetworkStatus::Online
                })
            });
            if !online {
                return StatusCode::CONFLICT.into_response();
            }
            let mut map = registry().lock().await;
            match map.get(&target.network) {
                Some(hub) => hub.clone(),
                None => {
                    let hub = Hub::new();
                    hub.start();
                    map.insert(target.network.clone(), hub.clone());
                    hub
                }
            }
        }
    };
    ws.max_frame_size(MAX_FRAME + 1024)
        .max_message_size(MAX_FRAME + 1024)
        .on_upgrade(move |socket| stream_session(hub, socket))
}

async fn stream_session(hub: Arc<Hub>, socket: WebSocket) {
    let mut control = hub.control.subscribe();
    let mut media = hub.media.subscribe();
    let mut stop = hub.shutdown.subscribe();
    hub.subscribers.fetch_add(1, Ordering::SeqCst);
    let (mut sink, mut source) = socket.split();
    let pending: Vec<Arc<[u8]>> = hub.pending.lock().await.drain(..).collect();
    for frame in pending {
        if sink.send(Message::Binary(frame.to_vec().into())).await.is_err() {
            hub.subscribers.fetch_sub(1, Ordering::SeqCst);
            return;
        }
    }
    let mut online: Vec<String> = hub.links.lock().await.keys().cloned().collect();
    online.sort();
    let _ = sink
        .send(Message::Text(presence_json(&online).into()))
        .await;
    let mut ping = interval(Duration::from_secs(20));
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.tick().await;
    loop {
        tokio::select! {
            result = stop.changed() => {
                if result.is_err() || *stop.borrow() {
                    break;
                }
            }
            incoming = source.next() => {
                match incoming {
                    Some(Ok(Message::Binary(data))) => hub.dispatch(&data).await,
                    Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {}
                    _ => break,
                }
            }
            event = control.recv() => {
                let text = match event {
                    Ok(ControlEvent::Frame(frame)) => {
                        if sink.send(Message::Binary(frame.to_vec().into())).await.is_err() { break; }
                        continue;
                    }
                    Ok(ControlEvent::Presence(peers)) => presence_json(&peers),
                    Ok(ControlEvent::Ack { id, peers }) => ack_json(&id, &peers),
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                if sink.send(Message::Text(text.into())).await.is_err() { break; }
            }
            frame = media.recv() => {
                match frame {
                    Ok(frame) => {
                        if sink.send(Message::Binary(frame.to_vec().into())).await.is_err() { break; }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            _ = ping.tick() => {
                if sink.send(Message::Ping(Vec::new().into())).await.is_err() { break; }
            }
        }
    }
    hub.subscribers.fetch_sub(1, Ordering::SeqCst);
}

async fn accept_loop(hub: Arc<Hub>) {
    let mut identity_rx = hub.identity.subscribe();
    let mut stop = hub.shutdown.subscribe();
    loop {
        if *stop.borrow() {
            break;
        }
        let Some(id) = next_identity(&mut identity_rx, &mut stop).await else {
            break;
        };
        let listener = match listen(&id) {
            Ok(listener) => listener,
            Err(_) => {
                tokio::select! {
                    _ = sleep(Duration::from_millis(500)) => {}
                    _ = identity_rx.changed() => { let _ = identity_rx.borrow_and_update(); }
                    _ = stop.changed() => {}
                }
                continue;
            }
        };
        loop {
            if *stop.borrow() {
                break;
            }
            tokio::select! {
                result = stop.changed() => {
                    if result.is_err() || *stop.borrow() { return; }
                }
                result = identity_rx.changed() => {
                    if result.is_err() { return; }
                    if identity_rx.borrow_and_update().as_ref() != Some(&id) { break; }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, addr)) => {
                            tokio::spawn(accept_one(hub.clone(), id.clone(), stream, addr));
                        }
                        Err(_) => sleep(Duration::from_millis(200)).await,
                    }
                }
            }
        }
    }
}

async fn accept_one(hub: Arc<Hub>, id: Identity, stream: TcpStream, addr: SocketAddr) {
    if addr.ip().is_ipv4() != id.local.is_ipv4() {
        return;
    }
    let _ = stream.set_nodelay(true);
    let _ = configure_keepalive(&stream);
    let mut stream = stream;
    let Ok(Some(line)) = read_hello(&mut stream).await else {
        return;
    };
    let Some((network_id, peer_id)) = parse_hello(&line) else {
        return;
    };
    if network_id != id.network_id || peer_id == id.self_id {
        return;
    }
    let known = hub
        .peers
        .read()
        .await
        .iter()
        .any(|peer| peer.peer_id == peer_id && peer.ip == addr.ip());
    if !known {
        return;
    }
    let hello = format!("FKMESSAGE2 {} {}\n", id.network_id, id.self_id);
    if stream.write_all(hello.as_bytes()).await.is_err() {
        return;
    }
    hub.register(peer_id, stream).await;
}

async fn dial_loop(hub: Arc<Hub>) {
    let mut identity_rx = hub.identity.subscribe();
    let mut stop = hub.shutdown.subscribe();
    loop {
        if *stop.borrow() {
            break;
        }
        let Some(id) = next_identity(&mut identity_rx, &mut stop).await else {
            break;
        };
        loop {
            tokio::select! {
                result = stop.changed() => {
                    if result.is_err() || *stop.borrow() { return; }
                }
                result = identity_rx.changed() => {
                    if result.is_err() { return; }
                    if identity_rx.borrow_and_update().as_ref() != Some(&id) { break; }
                }
                _ = sleep(Duration::from_secs(1)) => {
                    let peers = hub.peers.read().await.clone();
                    for peer in peers {
                        if peer.ip >= id.local || peer.ip.is_ipv4() != id.local.is_ipv4() {
                            continue;
                        }
                        if hub.links.lock().await.contains_key(&peer.peer_id) {
                            continue;
                        }
                        if !hub.dialing.lock().await.insert(peer.peer_id.clone()) {
                            continue;
                        }
                        tokio::spawn(dial_one(hub.clone(), id.clone(), peer));
                    }
                }
            }
        }
    }
}

async fn dial_one(hub: Arc<Hub>, id: Identity, peer: PeerRoute) {
    let result = async {
        let socket = bound(&id, 0)?;
        let mut stream = timeout(
            Duration::from_secs(2),
            socket.connect(SocketAddr::new(peer.ip, PORT)),
        )
        .await??;
        stream.set_nodelay(true)?;
        configure_keepalive(&stream)?;
        let hello = format!("FKMESSAGE2 {} {}\n", id.network_id, id.self_id);
        stream.write_all(hello.as_bytes()).await?;
        let line = read_hello(&mut stream)
            .await?
            .ok_or_else(|| anyhow::anyhow!("missing hello"))?;
        let (network_id, peer_id) = parse_hello(&line)
            .ok_or_else(|| anyhow::anyhow!("invalid hello"))?;
        ensure!(
            network_id == id.network_id && peer_id == peer.peer_id,
            "peer mismatch"
        );
        hub.register(peer.peer_id.clone(), stream).await;
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let _ = result;
    hub.dialing.lock().await.remove(&peer.peer_id);
}

async fn next_identity(
    rx: &mut watch::Receiver<Option<Identity>>,
    stop: &mut watch::Receiver<bool>,
) -> Option<Identity> {
    loop {
        if *stop.borrow() {
            return None;
        }
        if let Some(id) = rx.borrow_and_update().clone() {
            return Some(id);
        }
        tokio::select! {
            result = rx.changed() => {
                if result.is_err() {
                    return None;
                }
            }
            _ = stop.changed() => {
                if *stop.borrow() {
                    return None;
                }
            }
        }
    }
}

fn bound(identity: &Identity, port: u16) -> Result<TcpSocket> {
    let socket = if identity.local.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    ensure!(
        !identity.device.is_empty() && !identity.device.contains('/'),
        "missing TUN"
    );
    ensure!(
        std::path::Path::new("/sys/class/net")
            .join(&identity.device)
            .join("tun_flags")
            .is_file(),
        "interface is not a TUN"
    );
    socket2::SockRef::from(&socket).bind_device(Some(identity.device.as_bytes()))?;
    socket.set_reuseaddr(true)?;
    socket.bind(SocketAddr::new(identity.local, port))?;
    Ok(socket)
}

fn listen(identity: &Identity) -> Result<TcpListener> {
    Ok(bound(identity, PORT)?.listen(64)?)
}

async fn read_hello(stream: &mut TcpStream) -> Result<Option<String>> {
    // Read the greeting byte by byte so that no frame bytes sent right after
    // the greeting can be swallowed by a userspace read buffer.
    let read = async {
        let mut line = Vec::with_capacity(64);
        loop {
            if line.len() > MAX_HELLO {
                return Ok::<Option<String>, anyhow::Error>(None);
            }
            let mut byte = [0u8; 1];
            let n = stream.read(&mut byte).await?;
            if n == 0 {
                return Ok(None);
            }
            line.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
        if line.len() > MAX_HELLO {
            return Ok(None);
        }
        Ok(std::str::from_utf8(&line).ok().map(str::to_string))
    };
    timeout(Duration::from_secs(4), read).await?
}

fn parse_hello(line: &str) -> Option<(String, String)> {
    let line = line.trim_end_matches(['\n', '\r']);
    let mut parts = line.split(' ');
    let prefix = parts.next()?;
    let network_id = parts.next()?;
    let peer_id = parts.next()?;
    if prefix != "FKMESSAGE2"
        || parts.next().is_some()
        || network_id.is_empty()
        || peer_id.is_empty()
        || network_id.len() > 128
        || peer_id.len() > 128
        || network_id.chars().any(|c| c.is_whitespace() || c.is_control())
        || peer_id.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some((network_id.to_string(), peer_id.to_string()))
}

async fn read_frame(reader: &mut OwnedReadHalf) -> Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match reader.read_exact(&mut len).await {
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let n = u32::from_be_bytes(len) as usize;
    ensure!((1..=MAX_FRAME).contains(&n), "invalid length");
    let mut frame = vec![0u8; n];
    reader.read_exact(&mut frame).await?;
    Ok(Some(frame))
}

fn parse_browser_frame(data: &[u8]) -> Option<(u8, &str, &[u8])> {
    let (kind, to, payload) = parse_wire_frame(data)?;
    if to.len() > MAX_TO || to.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    Some((kind, to, payload))
}

fn parse_wire_frame(data: &[u8]) -> Option<(u8, &str, &[u8])> {
    let kind = *data.first()?;
    let to_len = *data.get(1)? as usize;
    let to = std::str::from_utf8(data.get(2..2 + to_len)?).ok()?;
    let payload = data.get(2 + to_len..)?;
    Some((kind, to, payload))
}

fn valid_payload(kind: u8, payload: &[u8]) -> bool {
    match kind {
        KIND_TEXT => {
            payload.len() > TEXT_ID_LEN
                && payload.len() <= TEXT_ID_LEN + MAX_TEXT
                && payload[..TEXT_ID_LEN].iter().all(|b| b.is_ascii_graphic())
                && std::str::from_utf8(&payload[TEXT_ID_LEN..]).is_ok()
        }
        KIND_VOICE_JOIN | KIND_VOICE_LEAVE | KIND_SCREEN_START | KIND_SCREEN_STOP
        | KIND_TYPING => payload.is_empty(),
        KIND_AUDIO => {
            !payload.is_empty() && payload.len() <= MAX_AUDIO && payload.len() % 2 == 0
        }
        KIND_SCREEN_FRAME => {
            payload.len() >= 2 && payload.len() <= MAX_FRAME && payload.starts_with(&[0xff, 0xd8])
        }
        _ => false,
    }
}

fn with_from(kind: u8, from: &str, scope: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + from.len() + payload.len());
    out.push(kind);
    out.push(from.len() as u8);
    out.extend_from_slice(from.as_bytes());
    out.push(scope);
    out.extend_from_slice(payload);
    out
}

fn presence_json(peers: &[String]) -> String {
    serde_json::json!({ "type": "presence", "peers": peers }).to_string()
}

fn ack_json(id: &str, peers: &[String]) -> String {
    serde_json::json!({ "type": "ack", "id": id, "peers": peers }).to_string()
}

fn same_origin(headers: &HeaderMap) -> bool {
    // A cookie-authenticated WebSocket must also be same-origin. The browser
    // cannot set Fetch Metadata or the Origin header on a cross-site socket.
    single_header_value(headers, "sec-fetch-site") == Some("same-origin")
        || single_header_value(headers, "origin")
            .and_then(|o| Url::parse(o).ok())
            .is_some_and(|o| {
                matches!(o.scheme(), "https" | "http")
                    && single_header_value(headers, "host")
                        .and_then(|host| Url::parse(&format!("{}://{host}", o.scheme())).ok())
                        .is_some_and(|host| host.origin() == o.origin())
            })
}
