//! DNS listeners owned by a single tunnel adapter and optional split DNS.
//!
//! Linux steers per-link split DNS through `resolvectl`; Windows installs
//! tagged NRPT rules through the built-in `DnsClient` PowerShell cmdlets so
//! the rules can be removed again without touching the registry. The listener
//! code itself is shared. Logging keeps the module compiling everywhere.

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
#[cfg(target_os = "linux")]
use tokio::process::Command;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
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
    #[cfg(target_os = "linux")]
    socket.bind_device(Some(interface.as_bytes()))?;
    #[cfg(not(target_os = "linux"))]
    let _ = interface;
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

#[cfg(target_os = "linux")]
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

/// The Linux `MeshDns::validate` rejects every non-Linux platform even though
/// the listener code itself is portable. Keep the same invariants locally on
/// Windows; the shared validator can drop its platform gate independently.
#[cfg(not(target_os = "linux"))]
fn validate_local(config: &MeshDns) -> Result<()> {
    use std::collections::HashSet;
    ensure!(
        config.records.len() <= 128 && config.domains.len() <= 32,
        "too many mesh DNS entries"
    );
    ensure!(
        config.resolver.is_some() != config.domains.is_empty(),
        "configure both a resolver and split DNS domains"
    );
    ensure!(
        config.tls_routes.len() <= 32 && config.tls_port.is_some() != config.tls_routes.is_empty(),
        "set a TLS listen port and at least one TLS route together"
    );
    if let Some(port) = config.tls_port {
        ensure!(port != 0 && port != 53, "invalid TLS listen port");
    }
    let mut hosts = HashSet::new();
    for route in &config.tls_routes {
        ensure!(
            route.local_port != 0 && hosts.insert(route.name.to_ascii_lowercase()),
            "invalid or duplicate TLS route"
        );
    }
    for name in config
        .domains
        .iter()
        .chain(config.records.iter().map(|r| &r.name))
        .chain(config.tls_routes.iter().map(|r| &r.name))
    {
        ensure!(
            name.contains('.')
                && name.len() <= 253
                && name.parse::<IpAddr>().is_err()
                && name.split('.').all(|part| !part.is_empty()
                    && part.len() <= 63
                    && !part.starts_with('-')
                    && !part.ends_with('-')
                    && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')),
            "invalid mesh DNS hostname: {name}"
        );
    }
    for address in config.records.iter().map(|r| r.address).chain(config.resolver) {
        ensure!(
            !address.is_unspecified() && !address.is_multicast() && !address.is_loopback(),
            "expected a unicast network address"
        );
    }
    let mut seen = HashSet::new();
    for record in &config.records {
        ensure!(
            seen.insert((record.name.to_ascii_lowercase(), record.address.is_ipv4())),
            "only one address per family and name is supported"
        );
    }
    Ok(())
}

/// Dropping the handle aborts the listener tasks (closing the sockets) and, on
/// Windows, removes the NRPT rules created for this runtime.
pub(crate) struct MeshDnsHandle {
    tasks: JoinSet<()>,
    #[cfg(target_os = "windows")]
    rules: Option<windows_rules::MeshDnsNrpt>,
}

/// Linux: clean listeners, `resolvectl` reverts the per-link settings when the
/// network runtime tears down its TUN device. Windows: rules are removed on
/// drop and the listeners close with the task set.
pub(crate) async fn start(
    config: &MeshDns,
    interface: &str,
    ips: &VirtualIps,
) -> Result<MeshDnsHandle> {
    let mut handle = MeshDnsHandle {
        tasks: JoinSet::new(),
        #[cfg(target_os = "windows")]
        rules: None,
    };
    if config.disabled() {
        return Ok(handle);
    }
    #[cfg(target_os = "linux")]
    config.validate()?;
    #[cfg(not(target_os = "linux"))]
    validate_local(config)?;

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
                handle.tasks.spawn(serve_tls(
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
            handle.tasks.spawn(serve(
                TcpListener::from_std(tcp.into())?,
                UdpSocket::from_std(udp.into())?,
                config.clone(),
            ));
        }
    }

    if let Some(ip) = config.resolver {
        #[cfg(target_os = "linux")]
        {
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
        #[cfg(target_os = "windows")]
        {
            let _ = interface;
            handle.rules = windows_rules::install(ip, &config.domains).await?;
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let _ = (interface, ip);
            anyhow::bail!("mesh DNS split resolver is not implemented on this platform");
        }
    }
    Ok(handle)
}

#[cfg(target_os = "windows")]
mod windows_rules {
    use anyhow::{bail, Context, Result};
    use fs2::FileExt;
    use serde_json::Value;
    use std::fs::{File, OpenOptions};
    use std::net::IpAddr;
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    const POWERSHELL: &str = "powershell.exe";
    const COMMENT_PREFIX: &str = "fuckipv6-mesh-dns:";
    const LOCK_NAME: &str = "mesh-dns.lock";
    const POWERSHELL_TIMEOUT: Duration = Duration::from_secs(20);
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    static SEQUENCE: AtomicU64 = AtomicU64::new(0);

    #[derive(Debug, Clone)]
    struct Rule {
        name: String,
        comment: String,
    }

    fn script_prefix() -> &'static str {
        "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); \
         $OutputEncoding = [System.Text.UTF8Encoding]::new($false); \
         $ProgressPreference = 'SilentlyContinue'; \
         $ErrorActionPreference = 'Stop'; "
    }

    fn quote(value: &str) -> String {
        format!("'{}'", value.replace('\'', "''"))
    }

    fn list_script() -> String {
        format!(
            "{prefix} $items = @(Get-DnsClientNrptRule | Where-Object {{ [string]$_.Comment -like {pattern} }} | ForEach-Object {{ \
             [pscustomobject]@{{ Name = [string]$_.Name; Comment = [string]$_.Comment }} }}); \
             if ($items.Count -eq 0) {{ [Console]::Out.Write('[]') }} else {{ [Console]::Out.Write((ConvertTo-Json -InputObject $items -Depth 3 -Compress)) }}",
            prefix = script_prefix(),
            pattern = quote("fuckipv6-mesh-dns:*"),
        )
    }

    fn remove_script(names: &[String]) -> String {
        let names = names
            .iter()
            .map(|name| quote(name))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{} foreach ($name in @({})) {{ Remove-DnsClientNrptRule -Name $name -Force -Confirm:$false }}",
            script_prefix(),
            names
        )
    }

    fn add_script(resolver: IpAddr, domains: &[String], comment: &str) -> String {
        let domains = domains
            .iter()
            .map(|domain| quote(domain))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{prefix} foreach ($domain in @({domains})) {{ Add-DnsClientNrptRule -Namespace $domain -NameServers {server} -Comment {comment} | Out-Null }}",
            prefix = script_prefix(),
            domains = domains,
            server = quote(&resolver.to_string()),
            comment = quote(comment),
        )
    }

    fn clear_cache_script() -> String {
        format!("{} Clear-DnsClientCache", script_prefix())
    }

    fn decode_output(output: std::process::Output) -> Result<String> {
        let stdout = String::from_utf8_lossy(&output.stdout);
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = if stderr.trim().is_empty() {
                stdout.trim().to_string()
            } else {
                stderr.trim().to_string()
            };
            bail!("PowerShell 退出码 {:?}: {}", output.status.code(), detail);
        }
        Ok(stdout
            .trim_start_matches('\u{feff}')
            .trim_end()
            .to_string())
    }

    async fn run_script(script: &str) -> Result<String> {
        let mut command = tokio::process::Command::new(POWERSHELL);
        command.args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ]);
        command.creation_flags(CREATE_NO_WINDOW);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let child = command.spawn().context("启动 PowerShell 失败")?;
        let output = tokio::time::timeout(POWERSHELL_TIMEOUT, child.wait_with_output())
            .await
            .context("执行 PowerShell 超时")??;
        decode_output(output)
    }

    fn run_script_blocking(script: &str) -> Result<String> {
        use std::os::windows::process::CommandExt;
        let mut command = std::process::Command::new(POWERSHELL);
        command.args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ]);
        command.creation_flags(CREATE_NO_WINDOW);
        let output = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .context("启动 PowerShell 失败")?;
        decode_output(output)
    }

    fn parse_rules(json: &str) -> Result<Vec<Rule>> {
        let text = json.trim().trim_start_matches('\u{feff}');
        if text.is_empty() {
            return Ok(Vec::new());
        }
        let value: Value =
            serde_json::from_str(text).with_context(|| format!("解析 NRPT 规则 JSON 失败: {text}"))?;
        let items = match &value {
            Value::Array(items) => items.iter().collect::<Vec<_>>(),
            Value::Object(_) => vec![&value],
            _ => bail!("NRPT 规则 JSON 不是对象或数组: {text}"),
        };
        Ok(items
            .into_iter()
            .map(|item| Rule {
                name: item
                    .get("Name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                comment: item
                    .get("Comment")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
            })
            .collect())
    }

    async fn list_rules() -> Result<Vec<Rule>> {
        parse_rules(&run_script(&list_script()).await?)
    }

    fn list_rules_blocking() -> Result<Vec<Rule>> {
        parse_rules(&run_script_blocking(&list_script())?)
    }

    async fn remove_rules(names: &[String]) -> Result<()> {
        if names.is_empty() {
            return Ok(());
        }
        run_script(&remove_script(names)).await.map(|_| ())
    }

    fn remove_rules_blocking(names: &[String]) -> Result<()> {
        if names.is_empty() {
            return Ok(());
        }
        run_script_blocking(&remove_script(names)).map(|_| ())
    }

    async fn clear_cache() -> Result<()> {
        run_script(&clear_cache_script()).await.map(|_| ())
    }

    fn clear_cache_blocking() -> Result<()> {
        run_script_blocking(&clear_cache_script()).map(|_| ())
    }

    fn lock_path() -> Result<PathBuf> {
        use windows_sys::Win32::UI::Shell::FOLDERID_ProgramData;
        let directory = crate::service::windows_service_storage::known_folder(
            &FOLDERID_ProgramData,
        )?
        .join("fuckipv6-dns");
        crate::service::windows_service_storage::prepare_private_directory(&directory)?;
        Ok(directory.join(LOCK_NAME))
    }

    fn acquire_lock() -> Result<Option<File>> {
        let path = lock_path()?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("打开 mesh DNS 进程锁 {} 失败", path.display()))?;
        match file.try_lock_exclusive() {
            Ok(()) => Ok(Some(file)),
            Err(error) if crate::fs_lock::is_contended(&error) => Ok(None),
            Err(error) => {
                Err(error).with_context(|| format!("无法锁定 mesh DNS 进程锁 {}", path.display()))
            }
        }
    }

    pub(super) struct MeshDnsNrpt {
        comment: String,
        restored: bool,
        _lock: Option<File>,
    }

    pub(super) async fn install(resolver: IpAddr, domains: &[String]) -> Result<Option<MeshDnsNrpt>> {
        let Some(lock) = acquire_lock()? else {
            tracing::warn!(
                "Windows mesh DNS 分流规则已由同一主机的另一个运行时管理，本次跳过写入"
            );
            return Ok(None);
        };

        let stale = list_rules()
            .await
            .context("读取旧 mesh DNS NRPT 规则失败")?
            .into_iter()
            .filter(|rule| rule.comment.starts_with(COMMENT_PREFIX))
            .map(|rule| rule.name)
            .filter(|name| !name.is_empty())
            .collect::<Vec<_>>();
        remove_rules(&stale)
            .await
            .context("清理旧 mesh DNS NRPT 规则失败")?;

        let comment = format!(
            "{COMMENT_PREFIX}{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        if let Err(error) = run_script(&add_script(resolver, domains, &comment)).await {
            if let Ok(rules) = list_rules().await {
                let names = rules
                    .into_iter()
                    .filter(|rule| rule.comment == comment)
                    .map(|rule| rule.name)
                    .collect::<Vec<_>>();
                let _ = remove_rules(&names).await;
            }
            return Err(error).context("添加 Windows mesh DNS NRPT 分流规则失败");
        }
        if let Err(error) = clear_cache().await {
            tracing::warn!(error = %format!("{error:#}"), "清空 Windows DNS 客户端缓存失败");
        }
        tracing::info!(
            "Windows mesh DNS 分流规则已接管: resolver={}, domains={:?}",
            resolver,
            domains
        );
        Ok(Some(MeshDnsNrpt {
            comment,
            restored: false,
            _lock: Some(lock),
        }))
    }

    impl MeshDnsNrpt {
        async fn cleanup_async(&mut self) -> Result<()> {
            if self.restored {
                return Ok(());
            }
            let rules = list_rules()
                .await
                .context("读取 mesh DNS NRPT 规则失败")?;
            let names = rules
                .into_iter()
                .filter(|rule| rule.comment == self.comment)
                .map(|rule| rule.name)
                .filter(|name| !name.is_empty())
                .collect::<Vec<_>>();
            remove_rules(&names)
                .await
                .context("删除 mesh DNS NRPT 规则失败")?;
            if let Err(error) = clear_cache().await {
                tracing::warn!(error = %format!("{error:#}"), "清空 Windows DNS 客户端缓存失败");
            }
            self.restored = true;
            Ok(())
        }

        fn cleanup_blocking(&mut self) {
            if self.restored {
                return;
            }
            let result = (|| -> Result<()> {
                let rules = list_rules_blocking().context("读取 mesh DNS NRPT 规则失败")?;
                let names = rules
                    .into_iter()
                    .filter(|rule| rule.comment == self.comment)
                    .map(|rule| rule.name)
                    .filter(|name| !name.is_empty())
                    .collect::<Vec<_>>();
                remove_rules_blocking(&names).context("删除 mesh DNS NRPT 规则失败")?;
                let _ = clear_cache_blocking();
                Ok(())
            })();
            match result {
                Ok(()) => self.restored = true,
                Err(error) => tracing::warn!(
                    error = %format!("{error:#}"),
                    "恢复 Windows mesh DNS NRPT 规则失败"
                ),
            }
        }
    }

    impl Drop for MeshDnsNrpt {
        fn drop(&mut self) {
            self.cleanup_blocking();
        }
    }
}
