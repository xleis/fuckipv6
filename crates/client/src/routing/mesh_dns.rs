//! DNS listeners owned by a single Linux TUN and optional per-link split DNS.
use anyhow::{ensure, Context, Result};
use fuckipv6_common::{routing::MeshDns, VirtualIps};
use simple_dns::{
    rdata::RData, Packet, PacketFlag, ResourceRecord, CLASS, OPCODE, QCLASS, QTYPE, RCODE, TYPE,
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    process::Command,
    task::JoinSet,
    time::timeout,
};

fn answer(data: &[u8], config: &MeshDns) -> Option<Vec<u8>> {
    // Reject oversized section counts before decoding an untrusted question.
    if data.len() < 12
        || data[4..10] != [0, 1, 0, 0, 0, 0]
        || u16::from_be_bytes([data[10], data[11]]) > 1
    {
        return None;
    }
    let query = Packet::parse(data).ok()?;
    if query.has_flags(PacketFlag::RESPONSE) {
        return None;
    }
    let mut reply = Packet::new_reply(query.id());
    if query.has_flags(PacketFlag::RECURSION_DESIRED) {
        reply.set_flags(PacketFlag::RECURSION_DESIRED);
    }
    let opcode = query.opcode();
    let q = query.questions.into_iter().next()?;
    let name = q.qname.to_string();
    if opcode != OPCODE::StandardQuery || q.qclass != QCLASS::CLASS(CLASS::IN) {
        *reply.rcode_mut() = RCODE::NotImplemented;
    } else {
        let mut known = false;
        for record in config
            .records
            .iter()
            .filter(|r| r.name.eq_ignore_ascii_case(&name))
        {
            known = true;
            let rdata = match (q.qtype, record.address) {
                (QTYPE::TYPE(TYPE::A) | QTYPE::ANY, IpAddr::V4(ip)) => RData::A(ip.into()),
                (QTYPE::TYPE(TYPE::AAAA) | QTYPE::ANY, IpAddr::V6(ip)) => RData::AAAA(ip.into()),
                _ => continue,
            };
            reply
                .answers
                .push(ResourceRecord::new(q.qname.clone(), CLASS::IN, 30, rdata));
        }
        if known {
            reply.set_flags(PacketFlag::AUTHORITATIVE_ANSWER);
        } else {
            *reply.rcode_mut() = RCODE::Refused;
        }
    }
    reply.questions.push(q);
    reply.build_bytes_vec_compressed().ok()
}

async fn tcp_query(mut stream: TcpStream, config: &MeshDns) -> Result<()> {
    loop {
        let size = stream.read_u16().await?;
        ensure!(size <= 4096, "oversize DNS question");
        let mut data = vec![0; size as usize];
        stream.read_exact(&mut data).await?;
        let response = answer(&data, config).context("invalid DNS question")?;
        stream.write_u16(response.len() as u16).await?;
        stream.write_all(&response).await?;
    }
}

async fn serve(tcp: TcpListener, udp: UdpSocket, config: Arc<MeshDns>) {
    let mut buf = [0; 4097];
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            res = udp.recv_from(&mut buf) => match res {
                Ok((n,peer)) if n < buf.len() => if let Some(response) = answer(&buf[..n], &config) { let _ = udp.send_to(&response,peer).await; },
                Ok(_) => (),
                Err(error) => { tracing::error!(%error,"mesh DNS UDP listener failed"); break; }
            },
            res = tcp.accept(), if clients.len() < 32 => match res {
                Ok((stream,_)) => { let config = config.clone(); clients.spawn(async move { let _ = timeout(Duration::from_secs(5),tcp_query(stream,&config)).await; }); }
                Err(error) => { tracing::error!(%error,"mesh DNS TCP listener failed"); break; }
            },
            _ = clients.join_next(), if !clients.is_empty() => (),
        }
    }
}

fn bound(addr: SocketAddr, interface: &str, kind: Type, proto: Protocol) -> Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), kind, Some(proto))?;
    socket.bind_device(Some(interface.as_bytes()))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    if kind == Type::STREAM {
        socket.set_reuse_address(true)?;
    }
    socket.set_nonblocking(true)?;
    socket
        .bind(&addr.into())
        .with_context(|| format!("bind mesh DNS on {interface}, {addr}"))?;
    Ok(socket)
}

async fn tls_route(mut inbound: TcpStream, config: &MeshDns) -> Result<()> {
    use rustls::server::Acceptor;
    // Inspect only the initial handshake. Replay those bytes verbatim so the
    // application retains its certificate, ALPN and client authentication.
    let (prefix, port) = timeout(Duration::from_secs(5), async {
        let mut acceptor = Acceptor::default();
        let mut prefix = Vec::new();
        let mut chunk = [0; 4096];
        loop {
            let n = inbound.read(&mut chunk).await?;
            ensure!(
                n > 0 && prefix.len() + n <= 32768,
                "invalid TLS ClientHello"
            );
            prefix.extend_from_slice(&chunk[..n]);
            let mut input = &chunk[..n];
            while !input.is_empty() {
                ensure!(
                    acceptor.read_tls(&mut input)? > 0,
                    "incomplete TLS handshake"
                );
                if let Some(accepted) = acceptor
                    .accept()
                    .map_err(|_| anyhow::anyhow!("invalid TLS handshake"))?
                {
                    let hello = accepted.client_hello();
                    let name = hello.server_name().context("TLS SNI required")?;
                    let route = config
                        .tls_routes
                        .iter()
                        .find(|r| r.name.eq_ignore_ascii_case(name))
                        .context("unknown TLS host")?;
                    return Ok::<_, anyhow::Error>((prefix, route.local_port));
                }
            }
        }
    })
    .await??;
    let mut upstream = timeout(
        Duration::from_secs(5),
        TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)),
    )
    .await??;
    upstream.write_all(&prefix).await?;
    tokio::io::copy_bidirectional(&mut inbound, &mut upstream).await?;
    Ok(())
}

async fn serve_tls(listener: TcpListener, config: Arc<MeshDns>) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            result = listener.accept(), if connections.len() < 128 => match result {
                Ok((stream,_)) => { let config = config.clone(); connections.spawn(async move { if let Err(error) = tls_route(stream,&config).await { tracing::debug!(%error,"mesh TLS proxy connection closed"); } }); }
                Err(error) => { tracing::error!(%error,"mesh TLS listener failed"); break; }
            },
            _ = connections.join_next(), if !connections.is_empty() => (),
        }
    }
}

async fn resolved(args: &[&str]) -> Result<()> {
    let out = timeout(
        Duration::from_secs(5),
        Command::new("resolvectl")
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    ensure!(
        out.status.success(),
        "resolvectl {}: {}",
        args[0],
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

/// Dropping the JoinSet closes listeners. resolved removes the associated
/// per-link settings when the network runtime tears down its TUN device.
pub(crate) async fn start(
    config: &MeshDns,
    interface: &str,
    ips: &VirtualIps,
) -> Result<JoinSet<()>> {
    let mut tasks = JoinSet::new();
    if config.disabled() {
        return Ok(tasks);
    }
    config.validate()?;
    if !config.records.is_empty() || config.tls_port.is_some() {
        ensure!(
            ips.ipv4.is_some() || ips.ipv6.is_some(),
            "mesh DNS requires an assigned address"
        );
        let config = Arc::new(config.clone());
        for ip in ips
            .ipv4
            .map(IpAddr::V4)
            .into_iter()
            .chain(ips.ipv6.map(IpAddr::V6))
        {
            if let Some(port) = config.tls_port {
                let listener = bound(
                    SocketAddr::new(ip, port),
                    interface,
                    Type::STREAM,
                    Protocol::TCP,
                )?;
                listener.listen(128)?;
                tasks.spawn(serve_tls(
                    TcpListener::from_std(listener.into())?,
                    config.clone(),
                ));
            }
            if config.records.is_empty() {
                continue;
            }
            let addr = SocketAddr::new(ip, 53);
            let tcp = bound(addr, interface, Type::STREAM, Protocol::TCP)?;
            tcp.listen(32)?;
            let udp = bound(addr, interface, Type::DGRAM, Protocol::UDP)?;
            tasks.spawn(serve(
                TcpListener::from_std(tcp.into())?,
                UdpSocket::from_std(udp.into())?,
                config.clone(),
            ));
        }
    }
    if let Some(ip) = config.resolver {
        let domains: Vec<_> = config.domains.iter().map(|d| format!("~{d}")).collect();
        let mut args = vec!["domain", interface];
        args.extend(domains.iter().map(String::as_str));
        let result = async {
            resolved(&["default-route", interface, "no"]).await?;
            resolved(&["dns", interface, &ip.to_string()]).await?;
            resolved(&args).await
        }
        .await;
        if result.is_err() {
            let _ = resolved(&["revert", interface]).await;
        }
        result?;
    }
    Ok(tasks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use simple_dns::{Name, Question};
    #[test]
    fn authoritative_exact_names_and_address_families() {
        let config: MeshDns = serde_json::from_str(
            r#"{"records":[{"name":"mail.example.net","address":"10.1.1.7"}]}"#,
        )
        .unwrap();
        for (name, ty, count, rcode) in [
            ("MAIL.example.net", TYPE::A, 1, RCODE::NoError),
            ("mail.example.net", TYPE::AAAA, 0, RCODE::NoError),
            ("other.example.net", TYPE::A, 0, RCODE::Refused),
        ] {
            let mut q = Packet::new_query(71);
            q.questions.push(Question::new(
                Name::new(name).unwrap(),
                ty.into(),
                QCLASS::CLASS(CLASS::IN),
                false,
            ));
            let data = answer(&q.build_bytes_vec().unwrap(), &config).unwrap();
            let reply = Packet::parse(&data).unwrap();
            assert_eq!(
                (reply.id(), reply.answers.len(), reply.rcode()),
                (71, count, rcode)
            );
        }
    }
}
