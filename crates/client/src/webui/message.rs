//! Pair two owner-selected online peers over their encrypted TUN. The browser
//! supplies identities only; it cannot choose a host, interface, or port.
use super::*;
use crate::node::{NodeControlHealth, NodeNetworkStatus};
use anyhow::{anyhow, ensure};
use futures::{SinkExt, StreamExt};
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

const PORT: u16 = 41967;
const MAX_FRAME: usize = 256 * 1024;
static SESSIONS: Semaphore = Semaphore::const_new(12);

#[derive(Deserialize)]
pub(super) struct Target {
    network: String,
    peer: String,
    #[serde(default)]
    notify: bool,
}
#[derive(PartialEq, Eq)]
struct Route {
    device: String,
    local: IpAddr,
    remote: IpAddr,
    network_id: String,
}

async fn route(ctrl: &AppController, target: &Target) -> Option<Route> {
    let s = ctrl.node_snapshot().await.ok()?;
    if s.control_health == NodeControlHealth::Unavailable {
        return None;
    }
    let membership = s.memberships.iter().find(|m| {
        m.network_name == target.network
            && m.state == fuckipv6_common::domain::MembershipState::Active
    })?;
    let net = s
        .networks
        .iter()
        .find(|n| n.name == target.network && n.status == NodeNetworkStatus::Online)?;
    let peer = s
        .peers
        .iter()
        .find(|p| p.network_name == target.network && p.online && p.peer_id == target.peer)?;
    let (local, remote) = if let (Some(l), Some(r)) = (net.assigned_ipv4, peer.virtual_ipv4) {
        (IpAddr::V4(l), IpAddr::V4(r))
    } else {
        (
            IpAddr::V6(net.assigned_ipv6?),
            IpAddr::V6(peer.virtual_ipv6),
        )
    };
    if local == remote
        || [local, remote]
            .iter()
            .any(|ip| ip.is_loopback() || ip.is_unspecified() || ip.is_multicast())
    {
        return None;
    }
    Some(Route {
        device: net.tun_name.clone(),
        local,
        remote,
        network_id: membership.network_id.clone(),
    })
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

pub(super) async fn open(
    State(ctrl): State<Arc<AppController>>,
    Query(target): Query<Target>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if !same_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(permit) = SESSIONS.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let Some(r) = route(&ctrl, &target).await else {
        return StatusCode::CONFLICT.into_response();
    };
    ws.max_frame_size(MAX_FRAME).max_message_size(MAX_FRAME).on_upgrade(move |socket| async move {
        let _permit = permit;
        let notify = target.notify;
        let watch_route = async {loop {sleep(Duration::from_secs(2)).await; if route(&ctrl,&target).await.as_ref()!=Some(&r){ break }}};
        tokio::select! { _ = watch_route => (), _ = timeout(Duration::from_secs(3600), bridge(socket,&r,notify)) => () }
    })
}

fn bound(route: &Route, port: u16) -> Result<TcpSocket> {
    let socket = if route.local.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    ensure!(
        !route.device.is_empty() && !route.device.contains('/'),
        "missing TUN"
    );
    ensure!(
        std::path::Path::new("/sys/class/net")
            .join(&route.device)
            .join("tun_flags")
            .is_file(),
        "interface is not a TUN"
    );
    socket2::SockRef::from(&socket).bind_device(Some(route.device.as_bytes()))?;
    socket.set_reuseaddr(true)?;
    socket.bind(SocketAddr::new(route.local, port))?;
    Ok(socket)
}
async fn accept(listener: TcpListener, ip: IpAddr) -> Result<TcpStream> {
    loop {
        let (s, a) = listener.accept().await?;
        if a.ip() == ip {
            return Ok(s);
        }
    }
}
async fn connect(r: &Route) -> Result<TcpStream> {
    if r.local > r.remote {
        return accept(bound(r, PORT)?.listen(4)?, r.remote).await;
    }
    loop {
        let socket = bound(r, 0)?;
        if let Ok(Ok(stream)) = timeout(
            Duration::from_secs(2),
            socket.connect(SocketAddr::new(r.remote, PORT)),
        )
        .await
        {
            return Ok(stream);
        }
        sleep(Duration::from_millis(750)).await;
    }
}
const INVITE_PORT: u16 = 41968;
static INBOXES: Semaphore = Semaphore::const_new(16);

// Invitations contain no user-controlled destination or message text. Resolve
// the source TUN address to a current peer again before notifying the owner.
pub(super) async fn inbox(
    State(ctrl): State<Arc<AppController>>,
    Query(target): Query<Target>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if !same_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(permit) = INBOXES.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let Some(r) = route(&ctrl, &target).await else {
        return StatusCode::CONFLICT.into_response();
    };
    let Ok(listener) = bound(&r, INVITE_PORT).and_then(|s| Ok(s.listen(8)?)) else {
        return StatusCode::CONFLICT.into_response();
    };
    ws.max_message_size(128).on_upgrade(move |mut ws| async move {
        let _permit = permit;
        let mut check = tokio::time::interval(Duration::from_secs(5));
        loop {
            tokio::select! {
                _ = ws.recv() => break,
                _ = check.tick() => if route(&ctrl, &target).await.as_ref() != Some(&r) { break },
                result = listener.accept() => {
                    let Ok((mut stream, addr)) = result else { break };
                    let token = format!("FKINVITE1 {}\n", r.network_id);
                    let mut data = vec![0; token.len()];
                    if !matches!(timeout(Duration::from_secs(1), stream.read_exact(&mut data)).await, Ok(Ok(_))) || data != token.as_bytes() { continue }
                    let Ok(snapshot) = ctrl.node_snapshot().await else { break };
                    let Some(peer) = snapshot.peers.iter().find(|p| p.online && p.network_name == target.network &&
                        (p.virtual_ipv4.map(IpAddr::V4) == Some(addr.ip()) || IpAddr::V6(p.virtual_ipv6) == addr.ip())) else { continue };
                    let request = Target {network: target.network.clone(), peer: peer.peer_id.clone(), notify:false};
                    if !route(&ctrl, &request).await.is_some_and(|path| path.device == r.device && path.network_id == r.network_id && path.remote == addr.ip()) { continue }
                    if ws.send(Message::Text(request.peer.into())).await.is_err() { break }
                }
            }
        }
    })
}

async fn notify_peer(r: &Route) -> Result<()> {
    let mut stream = bound(r, 0)?
        .connect(SocketAddr::new(r.remote, INVITE_PORT))
        .await?;
    stream
        .write_all(format!("FKINVITE1 {}\n", r.network_id).as_bytes())
        .await?;
    Ok(())
}

async fn bridge(mut socket: WebSocket, r: &Route, notify: bool) -> Result<()> {
    if notify {
        let _ = timeout(Duration::from_secs(2), notify_peer(r)).await;
    }
    let mut stream = tokio::select! { res=timeout(Duration::from_secs(90),connect(r)) => res??, _=socket.recv()=>return Ok(()) };
    stream.set_nodelay(true)?;
    let hello = format!("FKMESSAGE1 {}\n", r.network_id);
    timeout(Duration::from_secs(4), async {
        stream.write_all(hello.as_bytes()).await?;
        let mut reply = vec![0; hello.len()];
        stream.read_exact(&mut reply).await?;
        ensure!(reply == hello.as_bytes(), "network mismatch");
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    socket.send(Message::Text("ready".into())).await?;
    let (mut sink, mut source) = socket.split();
    let (mut reader, mut writer) = stream.into_split();
    let outbound = async {
        while let Some(msg) = source.next().await {
            match msg? {
                Message::Binary(data) if valid_frame(&data) => {
                    writer.write_u32(data.len() as u32).await?;
                    writer.write_all(&data).await?
                }
                Message::Ping(_) | Message::Pong(_) => (),
                _ => break,
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let inbound = async {
        loop {
            let n = reader.read_u32().await? as usize;
            ensure!((1..=MAX_FRAME).contains(&n), "invalid length");
            let mut frame = vec![0; n];
            reader.read_exact(&mut frame).await?;
            if !valid_frame(&frame) {
                return Err(anyhow!("invalid message"));
            }
            sink.send(Message::Binary(frame.into())).await?;
        }
    };
    tokio::select! {r=outbound=>r,r=inbound=>r}
}
fn valid_frame(frame: &[u8]) -> bool {
    match frame.split_first() {
        Some((1, text)) => {
            !text.is_empty() && text.len() <= 4096 && std::str::from_utf8(text).is_ok()
        }
        Some((2..=5, data)) => data.is_empty(),
        Some((6, audio)) => !audio.is_empty() && audio.len() <= 8192 && audio.len() % 2 == 0,
        Some((7, image)) => image.starts_with(&[0xff, 0xd8]) && frame.len() <= MAX_FRAME,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_invalid_or_oversized_frames() {
        assert!(valid_frame(b"\x01hello"));
        assert!(valid_frame(&[3]));
        for frame in [
            vec![0],
            vec![3, 1],
            vec![6, 0],
            vec![1; 4098],
            vec![7, 0, 0],
            vec![1, 255],
        ] {
            assert!(!valid_frame(&frame));
        }
    }
}
