//! Loopback DNS-over-HTTPS bridge used while Linux proxy routing is active.
//!
//! Resolv.conf nameservers are intentionally outside the tunnel's policy
//! bypasses. In networks with DNS pollution this means applications can fail
//! even when IP traffic through the tunnel is healthy. This bridge accepts
//! ordinary UDP/TCP DNS on loopback, forwards the raw DNS message to a
//! certificate-verified DoH endpoint over the tunnel, and restores the original
//! resolver configuration on shutdown.

use anyhow::{bail, Context, Result};
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{symlink, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};

use crate::routing::recovery::{DnsRecoveryMode, DnsRecoverySnapshot, RecoveryResourceState};
use crate::network_setup::{ensure_stage, NetworkSetupStage};
use super::{ DEFAULT_LISTEN_ADDR, DEFAULT_UPSTREAMS, DNS_MESSAGE_LIMIT, DNS_SHUTDOWN_TIMEOUT, finish_shutdown, handle_tcp_connection, listen_addr_from_env, remaining_before, resolve_query, run_tcp, run_udp, servfail_response, upstreams_from_env };

const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";
const NSSWITCH_CONF_PATH: &str = "/etc/nsswitch.conf";
const LOCK_PATH: &str = "/run/fuckipv6-dns.lock";
const RESOLV_BACKUP_NAME: &str = "resolv.conf.backup";
const NSSWITCH_BACKUP_NAME: &str = "nsswitch.conf.backup";
const DNSMASQ_BACKUP_NAME: &str = "dnsmasq-upstream.backup";
const PERSISTENT_CONFIG_DIR: &str = "/etc/fuckipv6";
const RUNTIME_BACKUP_DIR: &str = "/run/fuckipv6";
const MANAGED_RESOLV_MARKER: &str = "# Managed by fuckipv6 while the tunnel is active";
const RESOLV_SYMLINK_BACKUP_PREFIX: &[u8] = b"fuckipv6-resolv-symlink-v1\0";

/// DNS 接管备份目录。优先使用持久目录，避免重启后备份丢失导致残留的
/// 受管 resolv.conf 无法自动恢复；不可写时退回临时目录。
fn backup_dir() -> PathBuf {
    let persistent = Path::new(PERSISTENT_CONFIG_DIR);
    if persistent.is_dir() {
        let candidate = persistent.join("dns-backup");
        if std::fs::create_dir_all(&candidate).is_ok() {
            return candidate;
        }
    }
    let runtime = PathBuf::from(RUNTIME_BACKUP_DIR);
    let _ = std::fs::create_dir_all(&runtime);
    runtime
}

/// Read the live resolver configuration without treating a shared guard as
/// proof of DNS safety. Only the configured loopback bridge address is
/// authorized; any other resolver indicates an unsafe fallback.
pub(crate) fn recovery_snapshot() -> Result<DnsRecoverySnapshot> {
    let managed_resolver = listen_addr_from_env()?.ip();
    let dnsmasq_managed = openwrt_dnsmasq_upstreams_managed(managed_resolver);
    recovery_snapshot_at(
        Path::new(RESOLV_CONF_PATH),
        Path::new(NSSWITCH_CONF_PATH),
        managed_resolver,
        dnsmasq_managed,
    )
}

fn recovery_snapshot_at(
    resolv_conf_path: &Path,
    nsswitch_conf_path: &Path,
    managed_resolver: IpAddr,
    dnsmasq_managed: bool,
) -> Result<DnsRecoverySnapshot> {
    let contents = std::fs::read_to_string(resolv_conf_path).context("读取 DNS 解析配置失败")?;
    // OpenWrt/musl 等环境没有 /etc/nsswitch.conf，按默认的 files dns 处理。
    let nsswitch = std::fs::read_to_string(nsswitch_conf_path).unwrap_or_default();
    let mut authorized_resolvers = 0usize;
    let mut unsecured_resolvers = 0usize;
    for line in contents.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("nameserver") {
            continue;
        }
        match fields.next().and_then(|value| value.parse::<IpAddr>().ok()) {
            Some(address) if address == managed_resolver => authorized_resolvers += 1,
            // OpenWrt 上 /etc/resolv.conf 指向 dnsmasq 的本地监听地址，dnsmasq 再把
            // 上游转发给 DoH 桥；仅当 dnsmasq 上游确由本桥接管时才把回环解析器
            // 视为受管解析器，避免把普通回环解析器误判为安全。
            Some(address) if dnsmasq_managed && address.is_loopback() => {
                authorized_resolvers += 1
            }
            Some(_) | None => unsecured_resolvers += 1,
        }
    }

    let nss_bypasses_managed_resolver = nsswitch_hosts_use_resolve(&nsswitch);
    let (mode, state, insecure_fallback_detected) = if nss_bypasses_managed_resolver {
        (
            DnsRecoveryMode::SystemResolver,
            RecoveryResourceState::Degraded,
            true,
        )
    } else if authorized_resolvers > 0 && unsecured_resolvers == 0 {
        (DnsRecoveryMode::Doh, RecoveryResourceState::Healthy, false)
    } else if authorized_resolvers == 0 && unsecured_resolvers == 0 {
        (
            DnsRecoveryMode::Disabled,
            RecoveryResourceState::Missing,
            false,
        )
    } else {
        (
            DnsRecoveryMode::SystemResolver,
            RecoveryResourceState::Degraded,
            true,
        )
    };

    Ok(DnsRecoverySnapshot {
        mode,
        state,
        authorized_resolvers,
        unsecured_resolvers,
        insecure_fallback_detected,
    })
}

/// Owns the loopback DoH bridge and the temporary resolv.conf override.
#[derive(Debug)]
pub(crate) struct DohDnsGuard {
    previous_resolv_conf: Vec<u8>,
    previous_resolv_symlink: Option<PathBuf>,
    previous_nsswitch_conf: Option<Vec<u8>>,
    shutdown: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    restored: bool,
    resolv_conf_path: PathBuf,
    backup_path: PathBuf,
    nsswitch_conf_path: PathBuf,
    nsswitch_backup_path: PathBuf,
    resolvectl_interface: Option<String>,
    /// Some 表示当前通过 OpenWrt dnsmasq 上游接管 DNS，值为上游配置备份文件。
    dnsmasq_backup_path: Option<PathBuf>,
    _lock: File,
}

impl DohDnsGuard {
    /// Install the resolver bridge for the current process.
    ///
    /// A second client in a multi-network runtime does not own the host DNS
    /// configuration; in that case `Ok(None)` is returned so it can continue
    /// using the bridge installed by the first runtime.
    pub(crate) async fn install(tun_name: &str) -> Result<Option<Self>> {
        Self::install_inner(tun_name)
            .await
            .map_err(|error| ensure_stage(error, NetworkSetupStage::DnsSetup))
    }

    /// Restore resolver files left behind by an abnormal process exit before
    /// startup performs any network work. The lock distinguishes a stale backup
    /// from one still owned by a live runtime.
    pub(crate) fn restore_stale_host_configuration() -> Result<()> {
        let directory = backup_dir();
        restore_stale_host_configuration_at(
            Path::new(LOCK_PATH),
            &directory.join(NSSWITCH_BACKUP_NAME),
            Path::new(NSSWITCH_CONF_PATH),
            &directory.join(RESOLV_BACKUP_NAME),
            Path::new(RESOLV_CONF_PATH),
            &directory.join(DNSMASQ_BACKUP_NAME),
        )
        .map_err(|error| ensure_stage(error, NetworkSetupStage::DnsSetup))
    }

    async fn install_inner(tun_name: &str) -> Result<Option<Self>> {
        let Some(lock) = acquire_lock()? else {
            return Ok(None);
        };
        let backup_directory = backup_dir();
        let backup_path = backup_directory.join(RESOLV_BACKUP_NAME);
        let nsswitch_backup_path = backup_directory.join(NSSWITCH_BACKUP_NAME);
        let dnsmasq_backup_path = backup_directory.join(DNSMASQ_BACKUP_NAME);
        restore_stale_backup_at(
            &nsswitch_backup_path,
            Path::new(NSSWITCH_CONF_PATH),
            "NSS 主机解析",
        )?;
        restore_stale_resolv_backup_at(&backup_path, Path::new(RESOLV_CONF_PATH))?;
        restore_stale_dnsmasq_backup_at(&dnsmasq_backup_path)?;
        restore_managed_resolv_residue_at(Path::new(RESOLV_CONF_PATH))?;

        let listen_addr = listen_addr_from_env()?;
        let upstreams = upstreams_from_env()?;
        let udp = UdpSocket::bind(listen_addr)
            .await
            .with_context(|| format!("绑定本地 DoH DNS UDP 地址失败: {listen_addr}"))?;
        let tcp = TcpListener::bind(listen_addr)
            .await
            .with_context(|| format!("绑定本地 DoH DNS TCP 地址失败: {listen_addr}"))?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(8))
            .pool_idle_timeout(Duration::from_secs(60))
            .build()
            .context("创建 DoH HTTP 客户端失败")?;

        let mut previous_resolv_conf = Vec::new();
        let mut previous_resolv_symlink: Option<PathBuf> = None;
        let mut previous_nsswitch_conf: Option<Vec<u8>> = None;
        let mut resolvectl_interface = None;
        let mut dnsmasq_backup = None;

        if openwrt_dnsmasq_available() {
            // OpenWrt 上 /etc/resolv.conf 是 /tmp/resolv.conf 的符号链接，由 dnsmasq 的
            // localuse 机制维护；直接改写 /etc/resolv.conf 会在重启后残留。改为把
            // dnsmasq 的上游指向本地 DoH 桥，退出时再恢复原上游配置。
            let previous = capture_openwrt_dnsmasq_backup()?;
            let encoded = serde_json::to_vec(&previous).context("编码 dnsmasq 上游配置备份失败")?;
            save_backup_at(&dnsmasq_backup_path, &encoded)
                .context("创建 dnsmasq 上游配置备份失败")?;
            if let Err(error) = apply_openwrt_dnsmasq_upstream(listen_addr.ip()).await {
                let _ = revert_openwrt_dnsmasq_async(&previous).await;
                let _ = std::fs::remove_file(&dnsmasq_backup_path);
                return Err(error).context("配置 OpenWrt dnsmasq 上游 DNS 失败");
            }
            dnsmasq_backup = Some(dnsmasq_backup_path.clone());
        } else {
            previous_resolv_conf =
                std::fs::read(RESOLV_CONF_PATH).context("读取 /etc/resolv.conf 失败")?;
            previous_resolv_symlink = resolv_conf_symlink_target(Path::new(RESOLV_CONF_PATH))?;
            previous_nsswitch_conf = std::fs::read(NSSWITCH_CONF_PATH).ok();
            let managed = managed_resolv_conf(&previous_resolv_conf, listen_addr.ip());
            let managed_nsswitch = previous_nsswitch_conf
                .as_deref()
                .and_then(managed_nsswitch_conf);

            let resolv_write_result: Result<()> = (|| {
                if managed_nsswitch.is_some() {
                    save_backup_at(
                        &nsswitch_backup_path,
                        previous_nsswitch_conf.as_deref().unwrap_or_default(),
                    )
                    .context("创建 NSS 主机解析配置备份失败")?;
                }
                if let Err(error) = save_resolv_backup_to(
                    &backup_path,
                    &previous_resolv_conf,
                    previous_resolv_symlink.as_deref(),
                ) {
                    let _ = std::fs::remove_file(&backup_path);
                    let _ = std::fs::remove_file(&nsswitch_backup_path);
                    return Err(error);
                }
                if let Err(error) = install_resolv_conf(
                    Path::new(RESOLV_CONF_PATH),
                    &managed,
                    previous_resolv_symlink.is_some(),
                ) {
                    let _ = std::fs::remove_file(&backup_path);
                    let _ = std::fs::remove_file(&nsswitch_backup_path);
                    return Err(error).context("写入 DoH 本地 DNS 配置失败");
                }
                if let Some(managed_nsswitch) = managed_nsswitch.as_ref() {
                    if let Err(error) = std::fs::write(NSSWITCH_CONF_PATH, managed_nsswitch) {
                        let _ = restore_resolv_conf(
                            Path::new(RESOLV_CONF_PATH),
                            &previous_resolv_conf,
                            previous_resolv_symlink.as_deref(),
                        );
                        let _ = std::fs::remove_file(&backup_path);
                        let _ = std::fs::remove_file(&nsswitch_backup_path);
                        return Err(error).context("禁用绕过 DoH 的 systemd-resolved NSS 服务失败");
                    }
                }
                Ok(())
            })();

            if let Err(file_error) = resolv_write_result {
                tracing::warn!(
                    error = %format!("{file_error:#}"),
                    tun = tun_name,
                    "改写 /etc/resolv.conf 失败（可能带有只读或 chattr +i 锁），尝试通过 systemd-resolved (resolvectl) 接管 DNS"
                );
                install_via_resolvectl(tun_name, listen_addr.ip())
                    .await
                    .with_context(|| {
                        format!("改写 /etc/resolv.conf 失败 ({file_error:#})，且 resolvectl 接管也失败")
                    })?;
                resolvectl_interface = Some(tun_name.to_string());
            }
            if resolvectl_interface.is_some() || managed_nsswitch.is_none() {
                previous_nsswitch_conf = None;
            }
        }

        let (shutdown, shutdown_rx) = watch::channel(false);
        let tasks = vec![
            tokio::spawn(run_udp(
                udp,
                client.clone(),
                upstreams.clone(),
                shutdown_rx.clone(),
            )),
            tokio::spawn(run_tcp(tcp, client, upstreams.clone(), shutdown_rx)),
        ];

        let mode = if dnsmasq_backup.is_some() {
            "dnsmasq"
        } else if resolvectl_interface.is_some() {
            "resolvectl"
        } else {
            "resolv.conf"
        };
        tracing::info!(
            "DoH DNS 已接管系统解析: listen={}, upstreams={:?}, mode={}",
            listen_addr,
            upstreams,
            mode
        );

        Ok(Some(Self {
            previous_resolv_conf,
            previous_resolv_symlink,
            previous_nsswitch_conf,
            shutdown,
            tasks,
            restored: false,
            resolv_conf_path: PathBuf::from(RESOLV_CONF_PATH),
            backup_path,
            nsswitch_conf_path: PathBuf::from(NSSWITCH_CONF_PATH),
            nsswitch_backup_path,
            resolvectl_interface,
            dnsmasq_backup_path: dnsmasq_backup,
            _lock: lock,
        }))
    }

    pub(crate) fn uses_resolvectl(&self) -> bool {
        self.resolvectl_interface.is_some()
    }

    /// Stop accepting DNS requests, wait for both listeners to exit, and
    /// restore the original resolver config. Errors keep the guard owned by the
    /// route manager so cleanup can be retried.
    pub(crate) async fn shutdown(&mut self) -> Result<()> {
        self.shutdown_with_paths(DNS_SHUTDOWN_TIMEOUT).await
    }

    async fn shutdown_with_paths(&mut self, total_timeout: Duration) -> Result<()> {
        if self.restored && self.tasks.is_empty() {
            return Ok(());
        }

        let deadline = Instant::now() + total_timeout;
        let _ = self.shutdown.send(true);
        let mut failures = Vec::new();
        for task in &self.tasks {
            task.abort();
        }
        while !self.tasks.is_empty() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                failures.push("等待 DoH DNS 任务退出超过总期限".to_string());
                break;
            }
            match timeout(remaining, &mut self.tasks[0]).await {
                Ok(Ok(())) => {
                    self.tasks.remove(0);
                }
                Ok(Err(error)) if error.is_cancelled() => {
                    self.tasks.remove(0);
                }
                Ok(Err(error)) => {
                    failures.push(format!("DoH DNS 任务异常退出: {error}"));
                    self.tasks.remove(0);
                }
                Err(_) => {
                    failures.push("等待 DoH DNS 任务退出超过总期限".to_string());
                    break;
                }
            }
        }

        if let Some(iface) = self.resolvectl_interface.clone() {
            if let Err(error) = revert_via_resolvectl(&iface).await {
                failures.push(format!("恢复 resolvectl DNS 配置失败: {error}"));
            }
            if failures.is_empty() {
                self.restored = true;
            }
            return finish_shutdown(failures);
        }

        if let Some(backup_path) = self.dnsmasq_backup_path.clone() {
            if failures.is_empty() {
                let Some(remaining) = remaining_before(deadline) else {
                    failures.push("恢复 dnsmasq 上游 DNS 配置超过总期限".to_string());
                    return finish_shutdown(failures);
                };
                match timeout(
                    remaining,
                    revert_openwrt_dnsmasq_from_backup(&backup_path),
                )
                .await
                {
                    Ok(Ok(())) => {
                        let _ = std::fs::remove_file(&backup_path);
                        self.restored = true;
                        tracing::info!("已恢复 dnsmasq 上游 DNS 配置");
                    }
                    Ok(Err(error)) => {
                        failures.push(format!("恢复 dnsmasq 上游 DNS 配置失败: {error:#}"));
                    }
                    Err(_) => {
                        failures.push("恢复 dnsmasq 上游 DNS 配置超过总期限".to_string());
                    }
                }
            }
            return finish_shutdown(failures);
        }

        if failures.is_empty() {
            if let Some(previous_nsswitch_conf) = self.previous_nsswitch_conf.as_ref() {
                let Some(remaining) = remaining_before(deadline) else {
                    failures.push("恢复 NSS 主机解析配置超过总期限".to_string());
                    return finish_shutdown(failures);
                };
                match timeout(
                    remaining,
                    tokio::fs::write(&self.nsswitch_conf_path, previous_nsswitch_conf),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        failures.push(format!("恢复 /etc/nsswitch.conf 失败: {error}"))
                    }
                    Err(_) => failures.push("恢复 /etc/nsswitch.conf 超过总期限".to_string()),
                }
            }
        }

        if failures.is_empty() {
            let Some(remaining) = remaining_before(deadline) else {
                failures.push("恢复 DNS 配置超过总期限".to_string());
                return finish_shutdown(failures);
            };
            match timeout(remaining, async {
                restore_resolv_conf(
                    &self.resolv_conf_path,
                    &self.previous_resolv_conf,
                    self.previous_resolv_symlink.as_deref(),
                )
            })
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => failures.push(format!("恢复 /etc/resolv.conf 失败: {error}")),
                Err(_) => failures.push("恢复 /etc/resolv.conf 超过总期限".to_string()),
            }
        }

        if failures.is_empty() {
            let Some(remaining) = remaining_before(deadline) else {
                failures.push("删除 NSS 配置备份超过总期限".to_string());
                return finish_shutdown(failures);
            };
            match timeout(
                remaining,
                tokio::fs::remove_file(&self.nsswitch_backup_path),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
                Ok(Err(error)) => failures.push(format!("删除 NSS 配置备份失败: {error}")),
                Err(_) => failures.push("删除 NSS 配置备份超过总期限".to_string()),
            }
        }

        if failures.is_empty() {
            let Some(remaining) = remaining_before(deadline) else {
                failures.push("删除 DNS 配置备份超过总期限".to_string());
                return finish_shutdown(failures);
            };
            match timeout(remaining, tokio::fs::remove_file(&self.backup_path)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
                Ok(Err(error)) => failures.push(format!("删除 DNS 配置备份失败: {error}")),
                Err(_) => failures.push("删除 DNS 配置备份超过总期限".to_string()),
            }
        }

        if failures.is_empty() {
            self.restored = true;
            tracing::info!("已恢复原 DNS 解析配置");
        }

        finish_shutdown(failures)
    }

    fn abort_tasks(&mut self) {
        let _ = self.shutdown.send(true);
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Drop for DohDnsGuard {
    fn drop(&mut self) {
        if self.restored {
            return;
        }
        self.abort_tasks();
        if let Some(iface) = self.resolvectl_interface.as_deref() {
            let _ = std::process::Command::new("resolvectl")
                .args(["revert", iface])
                .status();
            let _ = std::process::Command::new("resolvectl")
                .arg("flush-caches")
                .status();
            self.restored = true;
            return;
        }
        if let Some(backup_path) = self.dnsmasq_backup_path.clone() {
            match revert_openwrt_dnsmasq_from_backup_sync(&backup_path) {
                Ok(()) => {
                    let _ = std::fs::remove_file(&backup_path);
                    self.restored = true;
                }
                Err(error) => {
                    tracing::warn!("恢复 dnsmasq 上游 DNS 配置失败: {error:#}");
                }
            }
            return;
        }
        let mut restored = true;
        if let Some(previous_nsswitch_conf) = self.previous_nsswitch_conf.as_ref() {
            if let Err(error) = std::fs::write(&self.nsswitch_conf_path, previous_nsswitch_conf) {
                tracing::warn!("恢复 /etc/nsswitch.conf 失败: {error:#}");
                restored = false;
            } else {
                let _ = std::fs::remove_file(&self.nsswitch_backup_path);
            }
        }
        if let Err(error) = restore_resolv_conf(
            &self.resolv_conf_path,
            &self.previous_resolv_conf,
            self.previous_resolv_symlink.as_deref(),
        ) {
            tracing::warn!("恢复 /etc/resolv.conf 失败: {error:#}");
        } else if restored {
            let _ = std::fs::remove_file(&self.backup_path);
            self.restored = true;
        }
    }
}



fn acquire_lock() -> Result<Option<File>> {
    acquire_lock_at(Path::new(LOCK_PATH))
}

fn acquire_lock_at(path: &Path) -> Result<Option<File>> {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("打开 DNS 配置锁失败: {}", path.display()))?;
    let result = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result == 0 {
        return Ok(Some(lock));
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
        return Ok(None);
    }
    Err(error).with_context(|| format!("锁定 DNS 配置文件失败: {}", path.display()))
}

fn restore_stale_host_configuration_at(
    lock_path: &Path,
    nsswitch_backup: &Path,
    nsswitch_conf: &Path,
    resolv_backup: &Path,
    resolv_conf: &Path,
    dnsmasq_backup: &Path,
) -> Result<()> {
    let Some(_lock) = acquire_lock_at(lock_path)? else {
        return Ok(());
    };
    restore_stale_backup_at(nsswitch_backup, nsswitch_conf, "NSS 主机解析")?;
    restore_stale_resolv_backup_at(resolv_backup, resolv_conf)?;
    if let Err(error) = restore_stale_dnsmasq_backup_at(dnsmasq_backup) {
        tracing::warn!(
            error = %format!("{error:#}"),
            "恢复残留 dnsmasq 上游配置失败，将在下次启动或安装 DNS 桥时重试"
        );
    }
    let _ = restore_managed_resolv_residue_at(resolv_conf)?;
    Ok(())
}

fn restore_stale_resolv_backup_at(backup: &Path, target: &Path) -> Result<()> {
    if !backup.exists() {
        return Ok(());
    }
    let previous = std::fs::read(backup).context("读取残留 DNS 配置备份失败")?;
    if let Some(symlink_target) = previous
        .strip_prefix(RESOLV_SYMLINK_BACKUP_PREFIX)
        .map(|path| PathBuf::from(OsString::from_vec(path.to_vec())))
    {
        restore_resolv_symlink(target, &symlink_target).context("恢复残留 DNS 符号链接失败")?;
    } else {
        std::fs::write(target, previous).context("恢复残留 DNS 配置失败")?;
    }
    std::fs::remove_file(backup).context("删除残留 DNS 配置备份失败")?;
    tracing::warn!("检测到上次异常退出，已先恢复原 DNS 配置");
    Ok(())
}

fn restore_stale_backup_at(backup: &Path, target: &Path, label: &str) -> Result<()> {
    if !backup.exists() {
        return Ok(());
    }
    let previous =
        std::fs::read(backup).with_context(|| format!("读取残留 {label} 配置备份失败"))?;
    std::fs::write(target, previous).with_context(|| format!("恢复残留 {label} 配置失败"))?;
    std::fs::remove_file(backup).with_context(|| format!("删除残留 {label} 配置备份失败"))?;
    tracing::warn!("检测到上次异常退出，已先恢复原 {label} 配置");
    Ok(())
}

fn save_resolv_backup_to(
    path: &Path,
    previous: &[u8],
    symlink_target: Option<&Path>,
) -> Result<()> {
    let mut contents = Vec::with_capacity(
        previous.len()
            + symlink_target
                .map(|path| path.as_os_str().as_bytes().len())
                .unwrap_or_default()
            + RESOLV_SYMLINK_BACKUP_PREFIX.len(),
    );
    if let Some(target) = symlink_target {
        contents.extend_from_slice(RESOLV_SYMLINK_BACKUP_PREFIX);
        contents.extend_from_slice(target.as_os_str().as_bytes());
    } else {
        contents.extend_from_slice(previous);
    }
    save_backup_at(path, &contents)
}

fn save_backup_at(path: &Path, previous: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .context("创建 DNS 配置备份失败")?;
    file.write_all(previous).context("写入 DNS 配置备份失败")?;
    file.sync_all().context("同步 DNS 配置备份失败")
}

fn resolv_conf_symlink_target(path: &Path) -> Result<Option<PathBuf>> {
    let metadata = std::fs::symlink_metadata(path).context("读取 /etc/resolv.conf 元数据失败")?;
    if metadata.file_type().is_symlink() {
        Ok(Some(
            std::fs::read_link(path).context("读取 /etc/resolv.conf 符号链接目标失败")?,
        ))
    } else {
        Ok(None)
    }
}

fn install_resolv_conf(path: &Path, managed: &[u8], replace_symlink: bool) -> Result<()> {
    if replace_symlink {
        replace_with_regular_file(path, managed)
    } else {
        std::fs::write(path, managed).context("写入 DNS 配置失败")
    }
}

fn restore_resolv_conf(path: &Path, previous: &[u8], symlink_target: Option<&Path>) -> Result<()> {
    match symlink_target {
        Some(target) => restore_resolv_symlink(path, target),
        None => std::fs::write(path, previous).context("恢复 DNS 配置失败"),
    }
}

fn restore_resolv_symlink(path: &Path, target: &Path) -> Result<()> {
    let temporary = temporary_resolver_path(path, "restore");
    let _ = std::fs::remove_file(&temporary);
    symlink(target, &temporary).context("创建待恢复的 DNS 符号链接失败")?;
    if let Err(error) = std::fs::rename(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error).context("原子恢复 DNS 符号链接失败");
    }
    Ok(())
}

fn replace_with_regular_file(path: &Path, contents: &[u8]) -> Result<()> {
    let temporary = temporary_resolver_path(path, "managed");
    let _ = std::fs::remove_file(&temporary);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&temporary)
        .context("创建待接管的 DNS 配置失败")?;
    if let Err(error) = file.write_all(contents).and_then(|_| file.sync_all()) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error).context("写入待接管的 DNS 配置失败");
    }
    if let Err(error) = std::fs::rename(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error).context("原子接管 DNS 配置失败");
    }
    Ok(())
}

fn temporary_resolver_path(path: &Path, purpose: &str) -> PathBuf {
    let name = path
        .file_name()
        .map(OsStr::as_bytes)
        .and_then(|name| std::str::from_utf8(name).ok())
        .unwrap_or("resolv.conf");
    path.with_file_name(format!(".{name}.fuckipv6-{purpose}-{}", std::process::id()))
}



fn managed_resolv_conf(previous: &[u8], listen_ip: IpAddr) -> Vec<u8> {
    let original = String::from_utf8_lossy(previous);
    let mut managed = String::new();
    for line in original.lines() {
        if !line.trim_start().starts_with("nameserver") {
            managed.push_str(line);
            managed.push('\n');
        }
    }
    managed.push_str(MANAGED_RESOLV_MARKER);
    managed.push('\n');
    managed.push_str(&format!("nameserver {listen_ip}\n"));
    managed.into_bytes()
}

fn nsswitch_hosts_use_resolve(contents: &str) -> bool {
    contents.lines().any(|line| {
        line.split_once(':').is_some_and(|(key, services)| {
            key.trim() == "hosts"
                && services
                    .split('#')
                    .next()
                    .unwrap_or_default()
                    .split_whitespace()
                    .any(|service| service == "resolve")
        })
    })
}

fn managed_nsswitch_conf(previous: &[u8]) -> Option<Vec<u8>> {
    let original = String::from_utf8_lossy(previous);
    let mut changed = false;
    let mut managed = String::with_capacity(original.len());
    for line in original.split_inclusive('\n') {
        let (body, ending) = if let Some(body) = line.strip_suffix("\r\n") {
            (body, "\r\n")
        } else if let Some(body) = line.strip_suffix('\n') {
            (body, "\n")
        } else {
            (line, "")
        };
        let rewritten = rewrite_nsswitch_hosts_line(body);
        if let Some(rewritten) = rewritten {
            changed = true;
            managed.push_str(&rewritten);
        } else {
            managed.push_str(body);
        }
        managed.push_str(ending);
    }
    changed.then(|| managed.into_bytes())
}

fn rewrite_nsswitch_hosts_line(line: &str) -> Option<String> {
    let (key, services) = line.split_once(':')?;
    if key.trim() != "hosts" {
        return None;
    }
    let (services, comment) = match services.find('#') {
        Some(index) => (&services[..index], Some(&services[index..])),
        None => (services, None),
    };
    let mut retained = Vec::new();
    let mut remove_attached_actions = false;
    let mut changed = false;
    for token in services.split_whitespace() {
        if token == "resolve" {
            changed = true;
            remove_attached_actions = true;
            continue;
        }
        if remove_attached_actions && token.starts_with('[') {
            continue;
        }
        remove_attached_actions = false;
        retained.push(token);
    }
    if !changed {
        return None;
    }
    if !retained.contains(&"dns") {
        retained.push("dns");
    }
    if retained.is_empty() {
        Some(match comment {
            Some(comment) => format!("{key}: {comment}"),
            None => format!("{key}:"),
        })
    } else {
        Some(match comment {
            Some(comment) => format!("{key}: {} {comment}", retained.join(" ")),
            None => format!("{key}: {}", retained.join(" ")),
        })
    }
}






#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct OpenWrtDnsmasqBackup {
    noresolv: Option<String>,
    servers: Vec<String>,
}

/// 检测当前系统是否使用 OpenWrt dnsmasq 管理上游解析。
fn openwrt_dnsmasq_available() -> bool {
    Path::new("/etc/init.d/dnsmasq").is_file()
        && Path::new("/etc/config/dhcp").is_file()
        && std::process::Command::new("uci")
            .args(["-q", "get", "dhcp.@dnsmasq[0]"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
}

/// 判断 OpenWrt dnsmasq 当前是否只把 DoH 桥地址作为上游。
fn openwrt_dnsmasq_upstreams_managed(managed_resolver: IpAddr) -> bool {
    if !openwrt_dnsmasq_available() {
        return false;
    }
    if uci_get("dhcp.@dnsmasq[0].noresolv")
        .ok()
        .flatten()
        .as_deref()
        != Some("1")
    {
        return false;
    }
    let Some(servers) = uci_get("dhcp.@dnsmasq[0].server").ok().flatten() else {
        return false;
    };
    let mut entries = servers.split_whitespace();
    let Some(first) = entries.next() else {
        return false;
    };
    std::iter::once(first).chain(entries).all(|entry| {
        let address = entry.split('#').next().unwrap_or(entry);
        let address = address.rsplit('/').next().unwrap_or(address);
        address
            .parse::<IpAddr>()
            .map(|ip| ip == managed_resolver)
            .unwrap_or(false)
    })
}

fn uci_get(key: &str) -> Result<Option<String>> {
    let output = std::process::Command::new("uci")
        .args(["-q", "get", key])
        .output()
        .with_context(|| format!("执行 uci get {key} 失败"))?;
    if !output.status.success() {
        return Ok(None);
    }
    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Ok(if value.is_empty() { None } else { Some(value) })
}

fn capture_openwrt_dnsmasq_backup() -> Result<OpenWrtDnsmasqBackup> {
    let noresolv = uci_get("dhcp.@dnsmasq[0].noresolv")?;
    let servers = uci_get("dhcp.@dnsmasq[0].server")?
        .map(|value| value.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default();
    Ok(OpenWrtDnsmasqBackup { noresolv, servers })
}

async fn run_uci(args: &[&str]) -> Result<()> {
    let output = timeout(
        Duration::from_secs(5),
        tokio::process::Command::new("uci").args(args).output(),
    )
    .await
    .context("执行 uci 超时")?
    .context("无法启动 uci")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("uci {:?} 失败: {}", args, stderr.trim());
    }
    Ok(())
}

async fn reload_dnsmasq() -> Result<()> {
    let output = timeout(
        Duration::from_secs(10),
        tokio::process::Command::new("/etc/init.d/dnsmasq")
            .arg("reload")
            .output(),
    )
    .await
    .context("重载 dnsmasq 超时")?
    .context("无法执行 /etc/init.d/dnsmasq reload")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("/etc/init.d/dnsmasq reload 失败: {}", stderr.trim());
    }
    Ok(())
}

fn reload_dnsmasq_sync() -> Result<()> {
    let output = std::process::Command::new("/etc/init.d/dnsmasq")
        .arg("reload")
        .output()
        .context("无法执行 /etc/init.d/dnsmasq reload")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("/etc/init.d/dnsmasq reload 失败: {}", stderr.trim());
    }
    Ok(())
}

async fn apply_openwrt_dnsmasq_upstream(listen_ip: IpAddr) -> Result<()> {
    let _ = run_uci(&["-q", "delete", "dhcp.@dnsmasq[0].server"]).await;
    let server_entry = format!("dhcp.@dnsmasq[0].server={listen_ip}");
    run_uci(&["add_list", &server_entry])
        .await
        .context("写入 dnsmasq 上游 DNS 失败")?;
    run_uci(&["set", "dhcp.@dnsmasq[0].noresolv=1"])
        .await
        .context("设置 dnsmasq noresolv 失败")?;
    run_uci(&["commit", "dhcp"])
        .await
        .context("提交 dnsmasq 配置失败")?;
    reload_dnsmasq().await
}

async fn revert_openwrt_dnsmasq_async(backup: &OpenWrtDnsmasqBackup) -> Result<()> {
    let _ = run_uci(&["-q", "delete", "dhcp.@dnsmasq[0].server"]).await;
    for server in &backup.servers {
        let entry = format!("dhcp.@dnsmasq[0].server={server}");
        run_uci(&["add_list", &entry])
            .await
            .context("恢复 dnsmasq 上游 DNS 失败")?;
    }
    match backup.noresolv.as_deref() {
        Some(value) => {
            let entry = format!("dhcp.@dnsmasq[0].noresolv={value}");
            run_uci(&["set", &entry])
                .await
                .context("恢复 dnsmasq noresolv 失败")?;
        }
        None => {
            let _ = run_uci(&["-q", "delete", "dhcp.@dnsmasq[0].noresolv"]).await;
        }
    }
    run_uci(&["commit", "dhcp"])
        .await
        .context("提交 dnsmasq 配置失败")?;
    reload_dnsmasq().await
}

fn revert_openwrt_dnsmasq_sync(backup: &OpenWrtDnsmasqBackup) -> Result<()> {
    let run = |args: &[&str]| -> Result<()> {
        let output = std::process::Command::new("uci")
            .args(args)
            .output()
            .context("无法启动 uci")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("uci {:?} 失败: {}", args, stderr.trim());
        }
        Ok(())
    };
    let _ = run(&["-q", "delete", "dhcp.@dnsmasq[0].server"]);
    for server in &backup.servers {
        let entry = format!("dhcp.@dnsmasq[0].server={server}");
        run(&["add_list", &entry]).context("恢复 dnsmasq 上游 DNS 失败")?;
    }
    match backup.noresolv.as_deref() {
        Some(value) => {
            let entry = format!("dhcp.@dnsmasq[0].noresolv={value}");
            run(&["set", &entry]).context("恢复 dnsmasq noresolv 失败")?;
        }
        None => {
            let _ = run(&["-q", "delete", "dhcp.@dnsmasq[0].noresolv"]);
        }
    }
    run(&["commit", "dhcp"]).context("提交 dnsmasq 配置失败")?;
    reload_dnsmasq_sync()
}

fn read_dnsmasq_backup(path: &Path) -> Result<OpenWrtDnsmasqBackup> {
    let data = std::fs::read(path).context("读取 dnsmasq 上游配置备份失败")?;
    serde_json::from_slice(&data).context("解析 dnsmasq 上游配置备份失败")
}

async fn revert_openwrt_dnsmasq_from_backup(path: &Path) -> Result<()> {
    let backup = read_dnsmasq_backup(path)?;
    revert_openwrt_dnsmasq_async(&backup).await
}

fn revert_openwrt_dnsmasq_from_backup_sync(path: &Path) -> Result<()> {
    let backup = read_dnsmasq_backup(path)?;
    revert_openwrt_dnsmasq_sync(&backup)
}

fn restore_stale_dnsmasq_backup_at(backup: &Path) -> Result<()> {
    if !backup.exists() {
        return Ok(());
    }
    let previous = read_dnsmasq_backup(backup)?;
    revert_openwrt_dnsmasq_sync(&previous).context("恢复残留 dnsmasq 上游 DNS 配置失败")?;
    std::fs::remove_file(backup).context("删除残留 dnsmasq 上游配置备份失败")?;
    tracing::warn!("检测到上次异常退出，已恢复原 dnsmasq 上游 DNS 配置");
    Ok(())
}

/// 清理旧版本（或无备份可用时）遗留在 /etc/resolv.conf 中的受管配置。
fn restore_managed_resolv_residue_at(target: &Path) -> Result<bool> {
    let Ok(contents) = std::fs::read_to_string(target) else {
        return Ok(false);
    };
    let has_marker = contents.contains(MANAGED_RESOLV_MARKER);
    let is_symlink = std::fs::symlink_metadata(target)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false);
    let openwrt_resolv = Path::new("/etc/init.d/dnsmasq").is_file()
        && Path::new("/tmp/resolv.conf").exists();
    if openwrt_resolv && !is_symlink {
        let tmp_contents = std::fs::read_to_string("/tmp/resolv.conf").unwrap_or_default();
        let mut nameserver_count = 0usize;
        let mut only_loopback = true;
        for line in contents.lines() {
            let mut fields = line.split_whitespace();
            if fields.next() != Some("nameserver") {
                continue;
            }
            nameserver_count += 1;
            match fields.next().and_then(|value| value.parse::<IpAddr>().ok()) {
                Some(address) if address.is_loopback() => {}
                _ => only_loopback = false,
            }
        }
        let same_as_runtime = contents.trim() == tmp_contents.trim();
        let loopback_only = nameserver_count > 0 && only_loopback;
        if has_marker || same_as_runtime || loopback_only {
            restore_resolv_symlink(target, Path::new("/tmp/resolv.conf"))
                .context("恢复 OpenWrt /etc/resolv.conf 符号链接失败")?;
            tracing::warn!(
                "检测到遗留的 DNS 接管配置，已恢复 /etc/resolv.conf -> /tmp/resolv.conf"
            );
            return Ok(true);
        }
    }
    if !has_marker {
        return Ok(false);
    }
    if openwrt_resolv {
        restore_resolv_symlink(target, Path::new("/tmp/resolv.conf"))
            .context("恢复 OpenWrt /etc/resolv.conf 符号链接失败")?;
        tracing::warn!("检测到遗留的 DNS 接管配置，已恢复 /etc/resolv.conf -> /tmp/resolv.conf");
        return Ok(true);
    }
    let stub = Path::new("/run/systemd/resolve/stub-resolv.conf");
    if stub.exists() {
        restore_resolv_symlink(target, stub)
            .context("恢复 systemd-resolved DNS 符号链接失败")?;
        tracing::warn!("检测到遗留的 DNS 接管配置，已恢复 systemd-resolved 符号链接");
        return Ok(true);
    }
    let mut cleaned = String::new();
    let mut skip_next_nameserver = false;
    for line in contents.lines() {
        if line.trim() == MANAGED_RESOLV_MARKER {
            skip_next_nameserver = true;
            continue;
        }
        if skip_next_nameserver && line.trim_start().starts_with("nameserver") {
            skip_next_nameserver = false;
            continue;
        }
        cleaned.push_str(line);
        cleaned.push('\n');
    }
    if !cleaned
        .lines()
        .any(|line| line.trim_start().starts_with("nameserver"))
    {
        cleaned.push_str("nameserver 1.1.1.1\nnameserver 8.8.8.8\n");
    }
    std::fs::write(target, cleaned).context("清理遗留 DNS 接管配置失败")?;
    tracing::warn!("检测到遗留的 DNS 接管配置，已清理并恢复默认解析器");
    Ok(true)
}

async fn run_resolvectl(args: &[&str]) -> Result<()> {
    let output = timeout(
        Duration::from_secs(3),
        tokio::process::Command::new("resolvectl")
            .args(args)
            .output(),
    )
    .await
    .context("执行 resolvectl 超时")?
    .context("无法启动 resolvectl")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("resolvectl {:?} 失败: {}", args, stderr.trim());
    }
    Ok(())
}

async fn install_via_resolvectl(tun_name: &str, listen_ip: IpAddr) -> Result<()> {
    let ip_str = listen_ip.to_string();
    run_resolvectl(&["dns", tun_name, &ip_str]).await?;
    if let Err(error) = run_resolvectl(&["domain", tun_name, "~."]).await {
        let _ = run_resolvectl(&["revert", tun_name]).await;
        return Err(error);
    }
    if let Err(error) = run_resolvectl(&["default-route", tun_name, "yes"]).await {
        let _ = run_resolvectl(&["revert", tun_name]).await;
        return Err(error);
    }
    let _ = run_resolvectl(&["flush-caches"]).await;
    Ok(())
}

async fn revert_via_resolvectl(tun_name: &str) -> Result<()> {
    run_resolvectl(&["revert", tun_name]).await?;
    let _ = run_resolvectl(&["flush-caches"]).await;
    Ok(())
}
