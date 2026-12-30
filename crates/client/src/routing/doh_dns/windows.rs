//! Windows host DNS takeover for the loopback DoH bridge.
//!
//! The bridge listens on loopback exactly like the Linux implementation. The
//! host is pointed at it with an NRPT wildcard rule (`Namespace: "."`) managed
//! through the built-in `DnsClient` PowerShell cmdlets. Rules are tagged with
//! a fixed comment so they can be identified, replaced and removed after a
//! crash. Nothing here touches the registry directly.

use super::{
    finish_shutdown, listen_addr_from_env, remaining_before, run_tcp, run_udp, upstreams_from_env,
    DNS_SHUTDOWN_TIMEOUT,
};
use crate::network_setup::{ensure_stage, NetworkSetupStage};
use crate::routing::recovery::{DnsRecoveryMode, DnsRecoverySnapshot, RecoveryResourceState};
use anyhow::{bail, Context, Result};
use fs2::FileExt;
use serde_json::Value;
use std::fs::{File, OpenOptions};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};

const POWERSHELL: &str = "powershell.exe";
const DOH_RULE_COMMENT: &str = "fuckipv6-doh-dns";
const DOH_DIR_NAME: &str = "fuckipv6-dns";
const DOH_LOCK_NAME: &str = "doh.lock";
const POWERSHELL_TIMEOUT: Duration = Duration::from_secs(20);
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone)]
struct NrptRule {
    name: String,
    namespaces: Vec<String>,
    name_servers: Vec<String>,
    comment: String,
}

impl NrptRule {
    fn is_ours(&self) -> bool {
        self.comment.starts_with(DOH_RULE_COMMENT)
    }
}

fn powershell_prefix() -> &'static str {
    "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); \
     $OutputEncoding = [System.Text.UTF8Encoding]::new($false); \
     $ProgressPreference = 'SilentlyContinue'; \
     $ErrorActionPreference = 'Stop'; "
}

fn powershell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn list_dot_rules_script() -> String {
    format!(
        "{} $items = @(Get-DnsClientNrptRule | Where-Object {{ @($_.Namespace) -contains '.' }} | ForEach-Object {{ \
         [pscustomobject]@{{ \
           Name = [string]$_.Name; \
           Namespace = @($_.Namespace | ForEach-Object {{ [string]$_ }}); \
           NameServers = @($_.NameServers | ForEach-Object {{ [string]$_ }}); \
           Comment = [string]$_.Comment \
         }} }}); \
         if ($items.Count -eq 0) {{ [Console]::Out.Write('[]') }} else {{ [Console]::Out.Write((ConvertTo-Json -InputObject $items -Depth 4 -Compress)) }}",
        powershell_prefix()
    )
}

fn remove_rules_script(names: &[String]) -> String {
    let names = names
        .iter()
        .map(|name| powershell_quote(name))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{} foreach ($name in @({})) {{ Remove-DnsClientNrptRule -Name $name -Force -Confirm:$false }}",
        powershell_prefix(),
        names
    )
}

fn add_rule_script(listen_ip: IpAddr) -> String {
    format!(
        "{prefix} Add-DnsClientNrptRule -Namespace {namespace} -NameServers {server} -Comment {comment} | Out-Null",
        prefix = powershell_prefix(),
        namespace = powershell_quote("."),
        server = powershell_quote(&listen_ip.to_string()),
        comment = powershell_quote(DOH_RULE_COMMENT),
    )
}

fn clear_cache_script() -> String {
    format!("{} Clear-DnsClientCache", powershell_prefix())
}

fn decode_powershell_output(output: std::process::Output) -> Result<String> {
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

#[cfg(windows)]
async fn run_powershell(script: &str) -> Result<String> {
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
    let output = timeout(POWERSHELL_TIMEOUT, child.wait_with_output())
        .await
        .context("执行 PowerShell 超时")??;
    decode_powershell_output(output)
}

#[cfg(windows)]
fn run_powershell_blocking(script: &str) -> Result<String> {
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
    decode_powershell_output(output)
}

fn json_strings(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(text)) => vec![text.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(ToOwned::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_rules(json: &str) -> Result<Vec<NrptRule>> {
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
        .map(|item| NrptRule {
            name: item
                .get("Name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            namespaces: json_strings(item.get("Namespace")),
            name_servers: json_strings(item.get("NameServers")),
            comment: item
                .get("Comment")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        })
        .collect())
}

async fn list_dot_rules() -> Result<Vec<NrptRule>> {
    parse_rules(&run_powershell(&list_dot_rules_script()).await?)
}

fn list_dot_rules_blocking() -> Result<Vec<NrptRule>> {
    parse_rules(&run_powershell_blocking(&list_dot_rules_script())?)
}

async fn remove_rule_names(names: &[String]) -> Result<()> {
    if names.is_empty() {
        return Ok(());
    }
    let script = remove_rules_script(names);
    run_powershell(&script).await.map(|_| ())
}

fn remove_rule_names_blocking(names: &[String]) -> Result<()> {
    if names.is_empty() {
        return Ok(());
    }
    let script = remove_rules_script(names);
    run_powershell_blocking(&script).map(|_| ())
}

async fn remove_our_rules() -> Result<usize> {
    let rules = list_dot_rules().await?;
    let names = rules
        .into_iter()
        .filter(NrptRule::is_ours)
        .map(|rule| rule.name)
        .filter(|name| !name.is_empty())
        .collect::<Vec<_>>();
    remove_rule_names(&names).await?;
    Ok(names.len())
}

fn remove_our_rules_blocking() -> Result<usize> {
    let rules = list_dot_rules_blocking()?;
    let names = rules
        .into_iter()
        .filter(NrptRule::is_ours)
        .map(|rule| rule.name)
        .filter(|name| !name.is_empty())
        .collect::<Vec<_>>();
    remove_rule_names_blocking(&names)?;
    Ok(names.len())
}

async fn clear_dns_cache() -> Result<()> {
    run_powershell(&clear_cache_script()).await.map(|_| ())
}

fn clear_dns_cache_blocking() -> Result<()> {
    run_powershell_blocking(&clear_cache_script()).map(|_| ())
}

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
    let rules = list_dot_rules_blocking()?;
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

        remove_our_rules().await.context("清理旧的 DoH DNS NRPT 规则失败")?;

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

        run_powershell(&add_rule_script(listen_addr.ip()))
            .await
            .context("添加 Windows DoH DNS NRPT 规则失败")?;
        if let Err(error) = clear_dns_cache().await {
            tracing::warn!(
                error = %format!("{error:#}"),
                "清空 Windows DNS 客户端缓存失败"
            );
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
            remove_our_rules_blocking()
                .context("清理上次异常退出遗留的 Windows DoH DNS NRPT 规则失败")?;
            let _ = clear_dns_cache_blocking();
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

        match remove_our_rules().await {
            Ok(_) => {
                if self.tasks.is_empty() {
                    self.restored = true;
                }
            }
            Err(error) => failures.push(format!("清理 Windows DoH DNS NRPT 规则失败: {error:#}")),
        }
        if let Err(error) = clear_dns_cache().await {
            tracing::warn!(error = %format!("{error:#}"), "清空 Windows DNS 客户端缓存失败");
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
        match remove_our_rules_blocking() {
            Ok(_) => {
                self.restored = true;
                let _ = clear_dns_cache_blocking();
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
