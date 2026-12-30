//! Windows Firewall allowance for the L4 Exit proxy listener.
//!
//! The listener is bound to the Wintun virtual address, but Windows Firewall
//! still authorizes inbound connections received on that interface. Each rule
//! is limited to the current executable, TCP port 41879 and the node's virtual
//! LAN address, and is removed when the proxy server shuts down.

use anyhow::{bail, Context, Result};
use std::net::IpAddr;
use std::path::Path;

const RULE_PREFIX: &str = "fuckipv6 L4 Exit TCP";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Default)]
pub(super) struct ExitFirewallAllowance {
    rules: Vec<String>,
}

impl ExitFirewallAllowance {
    pub(super) async fn install(ips: &[IpAddr], port: u16) -> Self {
        let executable = match std::env::current_exe() {
            Ok(executable) => executable,
            Err(error) => {
                tracing::warn!(%error, "无法定位当前 fuckipv6 可执行文件路径");
                return Self::default();
            }
        };
        let mut allowance = Self::default();
        for ip in ips {
            let name = rule_name(*ip, port);
            // 正常退出会删除规则，先直接添加可省掉一次 netsh 调用；
            // 仅当旧进程遗留同名规则时才删除后重加。
            let result = match add_rule(&name, &executable, *ip, port).await {
                Ok(()) => Ok(()),
                Err(_) => {
                    let _ = delete_rule(&name).await;
                    add_rule(&name, &executable, *ip, port).await
                }
            };
            match result {
                Ok(()) => allowance.rules.push(name),
                Err(error) => {
                    tracing::warn!(%error, %ip, "无法添加 L4 Exit 代理 Windows 防火墙入站规则");
                }
            }
        }
        allowance
    }

    pub(super) fn remove_best_effort(&mut self) {
        for name in self.rules.drain(..) {
            if let Err(error) = delete_rule_blocking(&name) {
                tracing::warn!(%error, rule = %name, "无法删除 L4 Exit 代理 Windows 防火墙规则");
            }
        }
    }
}

impl Drop for ExitFirewallAllowance {
    fn drop(&mut self) {
        self.remove_best_effort();
    }
}

fn rule_name(ip: IpAddr, port: u16) -> String {
    format!("{RULE_PREFIX} {port} {ip}")
}

fn add_rule_args<'a>(
    action: &'a str,
    name: &'a str,
    executable: Option<&'a Path>,
    ip: Option<IpAddr>,
    port: Option<u16>,
) -> Vec<String> {
    let mut args = vec![
        "advfirewall".to_string(),
        "firewall".to_string(),
        action.to_string(),
        "rule".to_string(),
        format!("name={name}"),
    ];
    if action == "add" {
        let executable = executable.expect("add rule requires executable");
        let ip = ip.expect("add rule requires address");
        let port = port.expect("add rule requires port");
        args.extend([
            "dir=in".to_string(),
            "action=allow".to_string(),
            "profile=any".to_string(),
            "enable=yes".to_string(),
            "protocol=TCP".to_string(),
            format!("localport={port}"),
            format!("localip={ip}"),
            format!("program={}", executable.display()),
        ]);
    }
    args
}

async fn add_rule(name: &str, executable: &Path, ip: IpAddr, port: u16) -> Result<()> {
    let args = add_rule_args("add", name, Some(executable), Some(ip), Some(port));
    let mut command = tokio::process::Command::new("netsh");
    command.args(&args);
    command.creation_flags(CREATE_NO_WINDOW);
    let output = command
        .output()
        .await
        .context("无法执行 netsh 添加 Windows 防火墙规则")?;
    if !output.status.success() {
        bail!(
            "{}",
            String::from_utf8_lossy(&output.stderr).trim().to_string()
        );
    }
    tracing::info!(rule = %name, listen = %ip, port, "已添加 L4 Exit 代理 Windows 防火墙规则");
    Ok(())
}

async fn delete_rule(name: &str) -> Result<()> {
    let args = add_rule_args("delete", name, None, None, None);
    let mut command = tokio::process::Command::new("netsh");
    command.args(&args);
    command.creation_flags(CREATE_NO_WINDOW);
    let output = command
        .output()
        .await
        .context("无法执行 netsh 删除 Windows 防火墙规则")?;
    if !output.status.success() {
        bail!(
            "{}",
            String::from_utf8_lossy(&output.stderr).trim().to_string()
        );
    }
    Ok(())
}

fn delete_rule_blocking(name: &str) -> Result<()> {
    use std::os::windows::process::CommandExt;
    let args = add_rule_args("delete", name, None, None, None);
    let mut command = std::process::Command::new("netsh");
    command.args(&args);
    command.creation_flags(CREATE_NO_WINDOW);
    let output = command
        .output()
        .context("无法执行 netsh 删除 Windows 防火墙规则")?;
    if !output.status.success() {
        bail!(
            "{}",
            String::from_utf8_lossy(&output.stderr).trim().to_string()
        );
    }
    Ok(())
}
