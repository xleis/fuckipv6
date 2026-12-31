//! Windows host DNS takeover for the loopback DoH bridge.
//!
//! The bridge listens on loopback exactly like the Linux implementation. The
//! host is pointed at it with an NRPT wildcard rule (`Namespace: "."`) written
//! directly to the Windows registry. Rules are tagged with a fixed comment so
//! they can be identified, replaced and removed after a crash.

use super::{
    finish_shutdown, listen_addr_from_env, remaining_before, run_tcp, run_udp, upstreams_from_env,
    DNS_SHUTDOWN_TIMEOUT,
};
use crate::network_setup::{ensure_stage, NetworkSetupStage};
use crate::routing::recovery::{DnsRecoveryMode, DnsRecoverySnapshot, RecoveryResourceState};
use crate::routing::windows_nrpt;
use anyhow::{Context, Result};
use fs2::FileExt;
use std::fs::{File, OpenOptions};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};

const DOH_RULE_COMMENT: &str = "fuckipv6-doh-dns";
const DOH_DIR_NAME: &str = "fuckipv6-dns";
const DOH_LOCK_NAME: &str = "doh.lock";

fn lock_path() -> Result<PathBuf> {
    use windows_sys::Win32::UI::Shell::FOLDERID_ProgramData;
    let directory = crate::service::windows_service_storage::known_folder(&FOLDERID_ProgramData)?
        .join(DOH_DIR_NAME);
    crate::service::windows_service_storage::prepare_private_directory(&directory)?;
    Ok(directory.join(DOH_LOCK_NAME))
}

fn acquire_lock() -> Result<Option<File>> {
    let path = lock_path()?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .with_context(|| format!("打开 DoH DNS 进程锁 {} 失败", path.display()))?;
    match file.try_lock_exclusive() {
        Ok(()) => Ok(Some(file)),
        Err(error) if crate::fs_lock::is_contended(&error) => Ok(None),
        Err(error) => Err(error).with_context(|| format!("无法锁定 DoH DNS 进程锁 {}", path.display())),
    }
}

/// Read the live Windows DNS takeover state. A single wildcard rule pointing
/// at the configured loopback bridge is reported as managed DoH; anything else
/// (including extra resolvers) is reported as an unmanaged system resolver.
pub(crate) fn recovery_snapshot() -> Result<DnsRecoverySnapshot> {
    let managed = listen_addr_from_env()?.ip();
    let rules = windows_nrpt::list_rules().context("读取 Windows NRPT 规则失败")?;
    if rules.is_empty() {
        return Ok(DnsRecoverySnapshot {
            mode: DnsRecoveryMode::Disabled,
            state: RecoveryResourceState::Missing,
            authorized_resolvers: 0,
            unsecured_resolvers: 0,
            insecure_fallback_detected: false,
        });
    }

    let mut authorized = 0usize;
    let mut unsecured = 0usize;
    for rule in &rules {
        if !rule.namespaces.iter().any(|namespace| namespace == ".") {
            continue;
        }
        if rule.name_servers.is_empty() {
            unsecured += 1;
            continue;
        }
        for server in &rule.name_servers {
            let normalized = server.trim().trim_start_matches('@');
            match normalized.parse::<IpAddr>() {
                Ok(ip) if ip == managed => authorized += 1,
                _ => unsecured += 1,
            }
        }
    }

    if authorized > 0 && unsecured == 0 {
        Ok(DnsRecoverySnapshot {
            mode: DnsRecoveryMode::Doh,
            state: RecoveryResourceState::Healthy,
            authorized_resolvers: authorized,
            unsecured_resolvers: 0,
            insecure_fallback_detected: false,
        })
    } else if authorized == 0 && unsecured == 0 {
        Ok(DnsRecoverySnapshot {
            mode: DnsRecoveryMode::Unknown,
            state: RecoveryResourceState::Missing,
            authorized_resolvers: 0,
            unsecured_resolvers: 0,
            insecure_fallback_detected: false,
        })
    } else {
        Ok(DnsRecoverySnapshot {
            mode: DnsRecoveryMode::SystemResolver,
            state: RecoveryResourceState::Degraded,
            authorized_resolvers: authorized,
            unsecured_resolvers: unsecured,
            insecure_fallback_detected: true,
        })
    }
}

/// Owns the loopback DoH bridge and the temporary NRPT wildcard rule.
pub(crate) struct DohDnsGuard {
    owned: bool,
    shutdown: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    restored: bool,
    _lock: Option<File>,
}

impl DohDnsGuard {
    /// Install the DoH bridge for the current process.
    ///
    /// A second runtime in the same host does not own the host DNS state; it
    /// receives a shared (non-owned) guard so it can keep using the bridge
    /// installed by the first runtime.
    pub(crate) async fn install(tun_name: &str) -> Result<Self> {
        Self::install_inner(tun_name)
            .await
            .map_err(|error| ensure_stage(error, NetworkSetupStage::DnsSetup))
    }

    async fn install_inner(tun_name: &str) -> Result<Self> {
        let listen_addr = listen_addr_from_env()?;
        let upstreams = upstreams_from_env()?;
        let Some(lock) = acquire_lock()? else {
            tracing::info!(
                "DoH DNS 已由同一主机的另一个运行时接管，复用现有 NRPT 规则（tun={tun_name}）"
            );
            return Ok(Self {
                owned: false,
                shutdown: watch::channel(false).0,
                tasks: Vec::new(),
                restored: true,
                _lock: None,
            });
        };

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

        windows_nrpt::remove_rules_by_comment_prefix(DOH_RULE_COMMENT)
            .context("清理旧 Windows DoH DNS NRPT 规则失败")?;
        windows_nrpt::add_rule(DOH_RULE_COMMENT, &[".".to_string()], &[listen_addr.ip()])
            .context("配置 Windows DoH DNS NRPT 规则失败")?;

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

        tracing::info!(
            "DoH DNS 已接管系统解析: listen={}, upstreams={:?}, mode=nrpt",
            listen_addr,
            upstreams
        );

        Ok(Self {
            owned: true,
            shutdown,
            tasks,
            restored: false,
            _lock: Some(lock),
        })
    }

    /// Remove NRPT rules left behind by an abnormal exit before startup
    /// performs any network work. The lock distinguishes a stale rule from one
    /// still owned by a live runtime.
    pub(crate) fn restore_stale_host_configuration() -> Result<()> {
        (|| -> Result<()> {
            let Some(_lock) = acquire_lock()? else {
                return Ok(());
            };
            windows_nrpt::remove_rules_by_comment_prefix(DOH_RULE_COMMENT)
                .context("清理上次异常退出遗留的 Windows DoH DNS NRPT 规则失败")?;
            Ok(())
        })()
        .map_err(|error| ensure_stage(error, NetworkSetupStage::DnsSetup))
    }

    pub(crate) fn uses_resolvectl(&self) -> bool {
        false
    }

    pub(crate) fn recovery_snapshot() -> Result<DnsRecoverySnapshot> {
        recovery_snapshot()
    }

    /// Stop accepting DNS requests and remove the temporary NRPT rule. Errors
    /// keep the guard owned by the route manager so cleanup can be retried.
    pub(crate) async fn shutdown(&mut self) -> Result<()> {
        if !self.owned || self.restored {
            return Ok(());
        }

        let deadline = Instant::now() + DNS_SHUTDOWN_TIMEOUT;
        let _ = self.shutdown.send(true);
        let mut failures = Vec::new();
        for task in &self.tasks {
            task.abort();
        }
        while !self.tasks.is_empty() {
            let Some(remaining) = remaining_before(deadline) else {
                failures.push("等待 DoH DNS 任务退出超过总期限".to_string());
                break;
            };
            match timeout(remaining, &mut self.tasks[0]).await {
                Ok(result) => {
                    let _ = result;
                    self.tasks.remove(0);
                }
                Err(_) => {
                    failures.push("等待 DoH DNS 任务退出超过总期限".to_string());
                    break;
                }
            }
        }

        match windows_nrpt::remove_rules_by_comment_prefix(DOH_RULE_COMMENT) {
            Ok(()) => {
                if self.tasks.is_empty() {
                    self.restored = true;
                }
            }
            Err(error) => failures.push(format!("清理 Windows DoH DNS NRPT 规则失败: {error:#}")),
        }
        finish_shutdown(failures)
    }
}

impl Drop for DohDnsGuard {
    fn drop(&mut self) {
        if !self.owned || self.restored {
            return;
        }
        let _ = self.shutdown.send(true);
        for task in &self.tasks {
            task.abort();
        }
        match windows_nrpt::remove_rules_by_comment_prefix(DOH_RULE_COMMENT) {
            Ok(()) => {
                self.restored = true;
            }
            Err(error) => {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "恢复 Windows DoH DNS NRPT 规则失败"
                );
            }
        }
    }
}
