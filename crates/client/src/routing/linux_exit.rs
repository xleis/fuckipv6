//! Linux forwarding and NAT resources for an Exit Node.
//!
//! Every firewall rule and host route is owned by this process. Rules live in
//! dedicated iptables/ip6tables chains so existing relay policy is not edited,
//! and cleanup only removes resources recorded by this manager.

use anyhow::{Context, Result};
use fuckipv6_common::{ExitNodeConfig, VirtualIps};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{timeout, Instant};

const ROUTE_PROTOCOL: &str = "99";
const IPTABLES_WAIT_SECONDS: &str = "5";
const MAX_STALE_JUMP_RULES: usize = 32;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(1);
const ROLLBACK_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Debug, Clone, PartialEq, Eq)]
struct IptablesRule {
    program: &'static str,
    table: Option<&'static str>,
    /// Complete rule arguments beginning with `-A`.
    args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CommandInvocation {
    program: String,
    args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CommandResult {
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

type CommandFuture<'a> = Pin<Box<dyn Future<Output = Result<CommandResult>> + Send + 'a>>;

trait ExitCommandRunner: Send + Sync {
    fn run(&self, invocation: CommandInvocation) -> CommandFuture<'_>;
    fn run_sync(&self, invocation: CommandInvocation) -> Result<CommandResult>;
    fn read_file(&self, path: &str) -> Result<String>;
    fn write_file(&self, path: &str, contents: &[u8]) -> Result<()>;
}

#[derive(Debug)]
struct SystemCommandRunner;

impl ExitCommandRunner for SystemCommandRunner {
    fn run(&self, invocation: CommandInvocation) -> CommandFuture<'_> {
        Box::pin(async move {
            let mut command = tokio::process::Command::new(&invocation.program);
            command.args(&invocation.args).kill_on_drop(true);
            let output = timeout(COMMAND_TIMEOUT, command.output())
                .await
                .map_err(|_| {
                    anyhow::anyhow!("{} 执行超过 {:?}", invocation.program, COMMAND_TIMEOUT)
                })?
                .with_context(|| format!("无法执行 {}", invocation.program))?;
            Ok(CommandResult {
                success: output.status.success(),
                stdout: output.stdout,
                stderr: output.stderr,
            })
        })
    }

    fn run_sync(&self, invocation: CommandInvocation) -> Result<CommandResult> {
        let mut command = std::process::Command::new(&invocation.program);
        command.args(&invocation.args);
        let output = run_sync_command(command)
            .with_context(|| format!("无法执行 {}", invocation.program))?;
        Ok(CommandResult {
            success: output.status.success(),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }

    fn read_file(&self, path: &str) -> Result<String> {
        Ok(std::fs::read_to_string(path)?)
    }

    fn write_file(&self, path: &str, contents: &[u8]) -> Result<()> {
        Ok(std::fs::write(Path::new(path), contents)?)
    }
}

fn run_sync_command(mut command: std::process::Command) -> Result<std::process::Output> {
    use std::process::Stdio;
    use std::time::{Duration as StdDuration, Instant as StdInstant};

    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().context("启动子进程失败")?;
    let deadline = StdInstant::now() + COMMAND_TIMEOUT;
    loop {
        if child.try_wait().context("读取子进程状态失败")?.is_some() {
            return child.wait_with_output().context("收集子进程输出失败");
        }
        if StdInstant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("子进程超过 {:?}", COMMAND_TIMEOUT);
        }
        std::thread::sleep(StdDuration::from_millis(10));
    }
}

#[derive(Debug)]
struct ClientForwardState {
    addresses: HashSet<IpAddr>,
    owned_routes: Vec<IpAddr>,
    rules: Vec<IptablesRule>,
    authorized: bool,
}

/// Owns forwarding, NAT and return-route resources for one Exit Node process.
pub struct LinuxExitForwarder {
    tun_name: String,
    external_v4_interface: String,
    external_v6_interface: Option<String>,
    forward_chain: String,
    nat_chain: String,
    clients: HashMap<String, ClientForwardState>,
    authorized_client_ids: HashSet<String>,
    total_clients: u64,
    draining: bool,
    drain_rules: Vec<IptablesRule>,
    ipv4_forward_changed: bool,
    ipv6_forward_changed: bool,
    cleaned: bool,
    runner: Arc<dyn ExitCommandRunner>,
}

impl fmt::Debug for LinuxExitForwarder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LinuxExitForwarder")
            .field("tun_name", &self.tun_name)
            .field("external_v4_interface", &self.external_v4_interface)
            .field("external_v6_interface", &self.external_v6_interface)
            .field("forward_chain", &self.forward_chain)
            .field("nat_chain", &self.nat_chain)
            .field("clients", &self.clients)
            .field("total_clients", &self.total_clients)
            .field("cleaned", &self.cleaned)
            .finish_non_exhaustive()
    }
}

impl LinuxExitForwarder {
    /// Install an Exit Node only when `enabled` is set.
    pub async fn install(config: &ExitNodeConfig, tun_name: &str) -> Result<Option<Self>> {
        if !config.enabled {
            return Ok(None);
        }

        let runner: Arc<dyn ExitCommandRunner> = Arc::new(SystemCommandRunner);
        let external_v4_interface = default_route_interface(runner.as_ref(), false)
            .await
            .context("无法读取 Exit Node 的 IPv4 默认路由")?
            .context("Exit Node 需要 IPv4 默认路由")?;
        let external_v6_interface = default_route_interface(runner.as_ref(), true)
            .await
            .context("无法读取 Exit Node 的 IPv6 默认路由")?;
        // Chain ownership is keyed by TUN name rather than PID so a crash and
        // restart can discover and purge resources left by the previous process.
        let forward_chain = chain_name("F", tun_name);
        let nat_chain = chain_name("N", tun_name);

        let mut manager = Self {
            tun_name: tun_name.to_string(),
            external_v4_interface,
            external_v6_interface,
            forward_chain,
            nat_chain,
            clients: HashMap::new(),
            authorized_client_ids: HashSet::new(),
            total_clients: 0,
            draining: false,
            drain_rules: Vec::new(),
            ipv4_forward_changed: false,
            ipv6_forward_changed: false,
            cleaned: false,
            runner,
        };

        manager
            .install_resources()
            .await
            .context("无法启用 Exit Node 转发")?;

        tracing::info!(
            "Exit Node 内核转发已就绪: tun={}, ipv4_out={}, ipv6_out={:?}, chains={}/{}",
            manager.tun_name,
            manager.external_v4_interface,
            manager.external_v6_interface,
            manager.forward_chain,
            manager.nat_chain
        );
        Ok(Some(manager))
    }

    async fn install_resources(&mut self) -> Result<()> {
        if let Err(error) = self.install_forwarding().await {
            if let Err(cleanup_error) = self.rollback_async().await {
                // Drop makes a final bounded retry using the resources still owned by self.
                return Err(error.context(format!("安装失败后的清理未完成: {cleanup_error:#}")));
            }
            return Err(error);
        }
        Ok(())
    }

    /// Whether the host has a usable outbound path for this family.
    pub fn supports(&self, destination: IpAddr) -> bool {
        match destination {
            IpAddr::V4(_) => true,
            IpAddr::V6(_) => self.external_v6_interface.is_some(),
        }
    }

    /// Number of clients whose forwarding resources are currently authorized.
    pub fn active_clients(&self) -> u32 {
        self.clients
            .values()
            .filter(|state| state.authorized)
            .count()
            .try_into()
            .unwrap_or(u32::MAX)
    }

    /// Number of distinct clients ever authorized by this forwarder.
    pub fn total_clients(&self) -> u64 {
        self.total_clients
    }

    /// Whether the forwarder is rejecting new client flows while retaining
    /// established flows, NAT state and return routes for a bounded interval.
    pub fn is_draining(&self) -> bool {
        self.draining
    }

    /// Stop accepting new client flows without tearing down resources needed
    /// by established flows. A top-of-chain conntrack DROP makes the change
    /// independent of existing per-client ACCEPT rule ordering.
    pub(crate) async fn begin_drain(&mut self) -> Result<()> {
        if self.cleaned {
            anyhow::bail!("Exit Node 转发资源已经清理，无法进入排空");
        }
        if self.draining {
            return Ok(());
        }

        let mut rules = Vec::new();
        // Always fence both address families. If this host had no IPv6
        // default route at install time the ip6tables chain may be absent;
        // that specific case is safe to skip, while an existing chain must
        // never keep accepting new flows during drain.
        for program in ["iptables", "ip6tables"] {
            let args = drain_forward_rule(&self.forward_chain, &self.tun_name);
            if let Err(error) = install_iptables_rule(
                self.runner.as_ref(),
                program,
                Some("filter"),
                args,
                &mut rules,
            )
            .await
            {
                if program == "ip6tables" && is_missing_firewall_resource(&error) {
                    tracing::debug!("Exit Node 无 IPv6 转发链，跳过 IPv6 排空规则");
                    continue;
                }
                self.drain_rules = rules;
                self.draining = true;
                let cleanup = self.cancel_drain().await;
                return match cleanup {
                    Ok(()) => Err(error).with_context(|| {
                        format!("安装 Exit Node 排空规则失败，已撤销部分规则 ({program})")
                    }),
                    Err(cleanup_error) => Err(anyhow::anyhow!(
                        "安装 Exit Node 排空规则失败 ({error:#})，部分规则清理失败: {cleanup_error:#}"
                    )),
                };
            }
        }

        self.drain_rules = rules;
        self.draining = true;
        tracing::info!(
            "Exit Node 已进入排空：{} 拒绝新客户端 flow，已建立 flow 保持",
            self.tun_name
        );
        Ok(())
    }

    /// Cancel a drain and restore acceptance for new client flows.
    pub(crate) async fn cancel_drain(&mut self) -> Result<()> {
        if self.drain_rules.is_empty() {
            self.draining = false;
            return Ok(());
        }

        let deadline = Instant::now() + ROLLBACK_TIMEOUT;
        let mut failures = Vec::new();
        for rule in self.drain_rules.clone().into_iter().rev() {
            let Some(remaining) = rollback_remaining(deadline) else {
                failures.push("撤销 Exit Node 排空规则超过总期限，剩余规则已保留".to_string());
                break;
            };
            match timeout(
                remaining.min(COMMAND_TIMEOUT),
                run_iptables_delete(self.runner.as_ref(), &rule),
            )
            .await
            {
                Ok(Ok(())) => {
                    self.drain_rules.retain(|installed| installed != &rule);
                }
                Ok(Err(error)) if is_missing_firewall_resource(&error) => {
                    self.drain_rules.retain(|installed| installed != &rule);
                }
                Ok(Err(error)) => {
                    failures.push(format!("撤销 Exit Node 排空规则失败: {error:#}"));
                }
                Err(_) => failures.push("撤销 Exit Node 排空规则超过单命令期限".to_string()),
            }
        }

        if failures.is_empty() {
            self.draining = false;
            tracing::info!(
                "Exit Node 排空已取消，重新接受新客户端 flow: {}",
                self.tun_name
            );
            Ok(())
        } else {
            failures.sort();
            failures.dedup();
            Err(anyhow::anyhow!("{}", failures.join("; ")))
        }
    }

    /// Remove stale Exit resources keyed by this TUN name without changing
    /// kernel forwarding sysctls. Both address families are always checked:
    /// a previous process may have installed IPv6 resources even when the
    /// current host no longer has an IPv6 default route.
    pub async fn purge_stale(tun_name: &str) -> Result<()> {
        let runner = SystemCommandRunner;
        Self::purge_stale_with_runner(&runner, tun_name).await
    }

    async fn purge_stale_with_runner(runner: &dyn ExitCommandRunner, tun_name: &str) -> Result<()> {
        let deadline = Instant::now() + ROLLBACK_TIMEOUT;
        purge_stale_chains_for_tun(runner, tun_name, deadline).await?;
        purge_stale_return_routes_for_tun(runner, tun_name, deadline).await
    }

    /// Grant forwarding resources to one authenticated client.
    pub async fn allow_client(&mut self, client_id: &str, virtual_ips: &VirtualIps) -> Result<()> {
        let addresses: HashSet<IpAddr> = [
            virtual_ips.ipv4.map(IpAddr::V4),
            virtual_ips.ipv6.map(IpAddr::V6),
        ]
        .into_iter()
        .flatten()
        .filter(|ip| !ip.is_unspecified())
        .collect();

        if let Some(existing) = self.clients.get(client_id) {
            if existing.authorized && existing.addresses == addresses {
                // Existing authenticated clients keep their established-flow
                // rules during drain. The top-of-chain conntrack DROP rejects
                // their new flows without interrupting packets already tracked.
                return Ok(());
            }
        }

        if self.draining {
            anyhow::bail!("Exit Node 正在排空，拒绝授权新客户端 {client_id}");
        }

        if self.clients.contains_key(client_id) {
            self.remove_client(client_id).await?;
        }

        let mut state = ClientForwardState {
            addresses: addresses.clone(),
            owned_routes: Vec::new(),
            rules: Vec::new(),
            authorized: false,
        };

        let result = async {
            let mut ordered_addresses: Vec<_> = addresses.into_iter().collect();
            ordered_addresses.sort_unstable();

            for address in ordered_addresses {
                if ensure_return_route(self.runner.as_ref(), &self.tun_name, address).await? {
                    state.owned_routes.push(address);
                }
            }

            if let Some(address) = virtual_ips.ipv4 {
                let source = host_prefix(IpAddr::V4(address))?;
                self.add_client_rules("iptables", &source, &mut state.rules)
                    .await?;
            }

            if let (Some(address), Some(interface)) =
                (virtual_ips.ipv6, self.external_v6_interface.as_deref())
            {
                let source = host_prefix(IpAddr::V6(address))?;
                self.add_client_rules_for_interface(
                    "ip6tables",
                    interface,
                    &source,
                    &mut state.rules,
                )
                .await?;
            }

            Ok::<(), anyhow::Error>(())
        }
        .await;

        if let Err(error) = result {
            let cleanup_deadline = Instant::now() + ROLLBACK_TIMEOUT;
            if let Err(cleanup_error) = rollback_client_state_for_tun(
                self.runner.as_ref(),
                &self.tun_name,
                &mut state,
                cleanup_deadline,
            )
            .await
            {
                tracing::warn!("撤销未完成授权的 Exit 资源失败: {cleanup_error:#}");
            }
            if !state.rules.is_empty() || !state.owned_routes.is_empty() {
                self.clients.insert(client_id.to_string(), state);
            }
            return Err(error)
                .with_context(|| format!("无法为客户端 {client_id} 安装 Exit Node 转发资源"));
        }

        state.authorized = true;
        self.clients.insert(client_id.to_string(), state);
        if self.authorized_client_ids.insert(client_id.to_string()) {
            self.total_clients = self.total_clients.saturating_add(1);
        }
        tracing::info!(
            "Exit Node 已授权客户端 {}: {:?}",
            client_id,
            self.clients
                .get(client_id)
                .map(|state| state.addresses.iter().copied().collect::<Vec<_>>())
                .unwrap_or_default()
        );
        Ok(())
    }

    /// Revoke all forwarding resources owned for one client.
    pub async fn remove_client(&mut self, client_id: &str) -> Result<()> {
        let Some(mut state) = self.clients.remove(client_id) else {
            return Ok(());
        };
        let deadline = Instant::now() + ROLLBACK_TIMEOUT;
        if let Err(error) = rollback_client_state_for_tun(
            self.runner.as_ref(),
            &self.tun_name,
            &mut state,
            deadline,
        )
        .await
        {
            self.clients.insert(client_id.to_string(), state);
            return Err(error);
        }
        tracing::info!("Exit Node 已撤销客户端 {} 的转发资源", client_id);
        Ok(())
    }

    async fn run_iptables(&self, program: &str, table: Option<&str>, args: &[&str]) -> Result<()> {
        run_iptables(self.runner.as_ref(), program, table, args).await
    }

    async fn install_forwarding(&mut self) -> Result<()> {
        self.ipv4_forward_changed =
            ensure_sysctl(self.runner.as_ref(), "/proc/sys/net/ipv4/ip_forward")?;
        if self.external_v6_interface.is_some() {
            self.ipv6_forward_changed = ensure_sysctl(
                self.runner.as_ref(),
                "/proc/sys/net/ipv6/conf/all/forwarding",
            )?;
        }

        self.purge_stale_chains().await?;
        self.purge_stale_return_routes().await?;
        self.run_iptables(
            "iptables",
            Some("filter"),
            &["-N", self.forward_chain.as_str()],
        )
        .await?;
        self.run_iptables("iptables", Some("nat"), &["-N", self.nat_chain.as_str()])
            .await?;
        self.install_terminal_drops("iptables").await?;
        self.run_iptables(
            "iptables",
            Some("filter"),
            &["-I", "FORWARD", "1", "-j", self.forward_chain.as_str()],
        )
        .await?;
        self.run_iptables(
            "iptables",
            Some("nat"),
            &["-I", "POSTROUTING", "1", "-j", self.nat_chain.as_str()],
        )
        .await?;

        if let Some(interface) = self.external_v6_interface.as_deref() {
            self.run_iptables(
                "ip6tables",
                Some("filter"),
                &["-N", self.forward_chain.as_str()],
            )
            .await?;
            self.run_iptables("ip6tables", Some("nat"), &["-N", self.nat_chain.as_str()])
                .await?;
            self.install_terminal_drops("ip6tables").await?;
            self.run_iptables(
                "ip6tables",
                Some("filter"),
                &["-I", "FORWARD", "1", "-j", self.forward_chain.as_str()],
            )
            .await?;
            self.run_iptables(
                "ip6tables",
                Some("nat"),
                &["-I", "POSTROUTING", "1", "-j", self.nat_chain.as_str()],
            )
            .await?;
            tracing::info!("Exit Node IPv6 出口网卡: {} (NAT66 已启用)", interface);
        } else {
            tracing::info!("Exit Node 未发现 IPv6 默认出口，公网 IPv6 转发不可用");
        }

        Ok(())
    }

    async fn install_terminal_drops(&self, program: &'static str) -> Result<()> {
        for args in terminal_forward_drop_rules(&self.forward_chain, &self.tun_name) {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            self.run_iptables(program, Some("filter"), &refs).await?;
        }
        Ok(())
    }

    async fn add_client_rules(
        &self,
        program: &'static str,
        source: &str,
        rules: &mut Vec<IptablesRule>,
    ) -> Result<()> {
        self.add_client_rules_for_interface(program, &self.external_v4_interface, source, rules)
            .await
    }

    async fn add_client_rules_for_interface(
        &self,
        program: &'static str,
        external_interface: &str,
        source: &str,
        rules: &mut Vec<IptablesRule>,
    ) -> Result<()> {
        // The terminal DROP rules stay at the bottom of the chain. Insert each
        // authenticated client exception above them so rules added while the
        // Exit Node is live remain reachable.
        for args in client_forward_rules(&self.forward_chain, &self.tun_name, source) {
            install_iptables_rule(self.runner.as_ref(), program, Some("filter"), args, rules)
                .await?;
        }
        let nat_rule = nat_masquerade_rule(&self.nat_chain, source, external_interface);
        install_iptables_rule(self.runner.as_ref(), program, Some("nat"), nat_rule, rules).await?;
        Ok(())
    }

    async fn purge_stale_return_routes(&self) -> Result<()> {
        let deadline = Instant::now() + ROLLBACK_TIMEOUT;
        purge_stale_return_routes_for_tun(self.runner.as_ref(), &self.tun_name, deadline).await
    }

    async fn purge_stale_chains(&mut self) -> Result<()> {
        let deadline = Instant::now() + ROLLBACK_TIMEOUT;
        purge_stale_chains_for_tun(self.runner.as_ref(), &self.tun_name, deadline).await
    }

    /// Remove every resource owned by this manager with a hard deadline.
    ///
    /// Ownership of each rule, route, chain and sysctl override is retained
    /// until its cleanup operation has completed successfully. If this future
    /// is cancelled by the caller, the same manager can safely retry.
    pub async fn rollback_async(&mut self) -> Result<()> {
        self.rollback_async_bounded(ROLLBACK_TIMEOUT).await
    }

    pub(crate) async fn rollback_within(&mut self, total_timeout: Duration) -> Result<()> {
        self.rollback_async_bounded(total_timeout).await
    }

    async fn rollback_async_bounded(&mut self, total_timeout: Duration) -> Result<()> {
        if self.cleaned {
            return Ok(());
        }

        let deadline = Instant::now() + total_timeout;
        let mut failures = Vec::new();
        let client_ids = self.clients.keys().cloned().collect::<Vec<_>>();
        for client_id in client_ids {
            let Some(state) = self.clients.get_mut(&client_id) else {
                continue;
            };
            if let Err(error) =
                rollback_client_state_for_tun(self.runner.as_ref(), &self.tun_name, state, deadline)
                    .await
            {
                failures.push(format!(
                    "删除 Exit 客户端 {client_id} 转发资源失败: {error:#}"
                ));
            }
            if state.rules.is_empty() && state.owned_routes.is_empty() {
                self.clients.remove(&client_id);
            }
        }

        for (program, table, builtin, chain) in
            owned_firewall_chains(&self.forward_chain, &self.nat_chain)
        {
            if rollback_remaining(deadline).is_none() {
                failures.push("Exit 防火墙清理超过总期限，剩余资源已保留".to_string());
                break;
            }
            if let Err(error) = cleanup_iptables_chain_bounded(
                self.runner.as_ref(),
                program,
                table,
                builtin,
                chain,
                deadline,
            )
            .await
            {
                failures.push(format!("清理 {program} 链 {chain} 失败: {error:#}"));
            }
        }

        if self.ipv4_forward_changed && rollback_remaining(deadline).is_some() {
            match restore_sysctl(self.runner.as_ref(), "/proc/sys/net/ipv4/ip_forward") {
                Ok(()) => self.ipv4_forward_changed = false,
                Err(error) => failures.push(format!("恢复 IPv4 转发开关失败: {error:#}")),
            }
        } else if self.ipv4_forward_changed {
            failures.push("恢复 IPv4 转发开关超过总期限，状态已保留".to_string());
        }
        if self.ipv6_forward_changed && rollback_remaining(deadline).is_some() {
            match restore_sysctl(
                self.runner.as_ref(),
                "/proc/sys/net/ipv6/conf/all/forwarding",
            ) {
                Ok(()) => self.ipv6_forward_changed = false,
                Err(error) => failures.push(format!("恢复 IPv6 转发开关失败: {error:#}")),
            }
        } else if self.ipv6_forward_changed {
            failures.push("恢复 IPv6 转发开关超过总期限，状态已保留".to_string());
        }

        if failures.is_empty() {
            self.cleaned = true;
            Ok(())
        } else {
            failures.sort();
            failures.dedup();
            Err(anyhow::anyhow!("{}", failures.join("; ")))
        }
    }

    /// Synchronous last-resort cleanup used by `Drop` and legacy callers.
    ///
    /// Runtime shutdown uses [`rollback_async`](Self::rollback_async), which
    /// also applies one overall deadline instead of one deadline per command.
    pub fn rollback(&mut self) -> Result<()> {
        if self.cleaned {
            return Ok(());
        }

        let mut failures = Vec::new();
        let clients = std::mem::take(&mut self.clients);
        for (client_id, mut state) in clients {
            let mut failed_rules = Vec::new();
            for rule in state.rules.iter().rev() {
                if let Err(error) = run_iptables_sync_delete(self.runner.as_ref(), rule) {
                    if !is_missing_firewall_resource(&error) {
                        failures.push(format!(
                            "删除 Exit 客户端 {client_id} iptables 规则失败: {error:#}"
                        ));
                        failed_rules.push(rule.clone());
                    }
                }
            }
            failed_rules.reverse();

            let mut failed_routes = Vec::new();
            for address in state.owned_routes.iter().rev() {
                if let Err(error) =
                    remove_return_route_sync(self.runner.as_ref(), &self.tun_name, *address)
                {
                    failures.push(format!(
                        "删除 Exit 客户端 {client_id} 回程路由失败: {error:#}"
                    ));
                    failed_routes.push(*address);
                }
            }
            failed_routes.reverse();
            state.rules = failed_rules;
            state.owned_routes = failed_routes;
            if !state.rules.is_empty() || !state.owned_routes.is_empty() {
                self.clients.insert(client_id, state);
            }
        }

        for (program, table, builtin, chain) in
            owned_firewall_chains(&self.forward_chain, &self.nat_chain)
        {
            if let Err(error) =
                cleanup_iptables_chain_sync(self.runner.as_ref(), program, table, builtin, chain)
            {
                failures.push(format!("清理 {program} 链 {chain} 失败: {error:#}"));
            }
        }

        if self.ipv4_forward_changed {
            match restore_sysctl(self.runner.as_ref(), "/proc/sys/net/ipv4/ip_forward") {
                Ok(()) => self.ipv4_forward_changed = false,
                Err(error) => failures.push(format!("恢复 IPv4 转发开关失败: {error:#}")),
            }
        }
        if self.ipv6_forward_changed {
            match restore_sysctl(
                self.runner.as_ref(),
                "/proc/sys/net/ipv6/conf/all/forwarding",
            ) {
                Ok(()) => self.ipv6_forward_changed = false,
                Err(error) => failures.push(format!("恢复 IPv6 转发开关失败: {error:#}")),
            }
        }

        if failures.is_empty() {
            self.cleaned = true;
            Ok(())
        } else {
            failures.sort();
            failures.dedup();
            Err(anyhow::anyhow!("{}", failures.join("; ")))
        }
    }
}

impl Drop for LinuxExitForwarder {
    fn drop(&mut self) {
        if let Err(error) = self.rollback() {
            tracing::warn!("未能清除全部 Exit Node 转发设置: {error:#}");
        }
    }
}

async fn install_iptables_rule(
    runner: &dyn ExitCommandRunner,
    program: &'static str,
    table: Option<&'static str>,
    args: Vec<String>,
    rules: &mut Vec<IptablesRule>,
) -> Result<()> {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_iptables(runner, program, table, &refs).await?;
    rules.push(IptablesRule {
        program,
        table,
        args,
    });
    Ok(())
}

async fn rollback_client_state_for_tun(
    runner: &dyn ExitCommandRunner,
    tun_name: &str,
    state: &mut ClientForwardState,
    deadline: Instant,
) -> Result<()> {
    let mut failures = Vec::new();

    for rule in state.rules.clone().into_iter().rev() {
        let Some(remaining) = rollback_remaining(deadline) else {
            failures.push("清理 Exit 客户端 iptables 超过总期限，剩余规则已保留".to_string());
            break;
        };
        match timeout(
            remaining.min(COMMAND_TIMEOUT),
            run_iptables_delete(runner, &rule),
        )
        .await
        {
            Ok(Ok(())) => {
                state.rules.retain(|installed| installed != &rule);
            }
            Ok(Err(error)) if is_missing_firewall_resource(&error) => {
                state.rules.retain(|installed| installed != &rule);
            }
            Ok(Err(error)) => {
                failures.push(format!("删除 Exit Node iptables 规则失败: {error:#}"));
            }
            Err(_) => failures.push("删除 Exit Node iptables 规则超过期限".to_string()),
        }
    }

    for address in state.owned_routes.clone().into_iter().rev() {
        let Some(remaining) = rollback_remaining(deadline) else {
            failures.push("清理 Exit 客户端回程路由超过总期限，剩余路由已保留".to_string());
            break;
        };
        match timeout(
            remaining.min(COMMAND_TIMEOUT),
            remove_return_route(runner, tun_name, address),
        )
        .await
        {
            Ok(Ok(())) => {
                state.owned_routes.retain(|installed| *installed != address);
            }
            Ok(Err(error)) => {
                failures.push(format!(
                    "删除 Exit Node 回程路由失败 ({address}): {error:#}"
                ));
            }
            Err(_) => failures.push(format!("删除 Exit Node 回程路由超过期限 ({address})")),
        }
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(anyhow::anyhow!("{}", failures.join("; ")))
    }
}

async fn default_route_interface(
    runner: &dyn ExitCommandRunner,
    ipv6: bool,
) -> Result<Option<String>> {
    let mut args = vec!["route".to_string()];
    if ipv6 {
        args.insert(0, "-6".to_string());
    }
    args.extend(["show", "default"].into_iter().map(str::to_string));
    let output = runner
        .run(CommandInvocation {
            program: "ip".to_string(),
            args,
        })
        .await
        .context("无法执行 ip route show default")?;
    if !output.success {
        anyhow::bail!(
            "读取默认路由失败: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let stdout = std::str::from_utf8(&output.stdout).context("无法解析默认路由输出")?;
    if stdout.trim().is_empty() {
        return Ok(None);
    }
    parse_default_route_interface(stdout)
        .map(Some)
        .context("默认路由中没有可用的出口网卡")
}

fn parse_default_route_interface(output: &str) -> Option<String> {
    for line in output.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("default") {
            continue;
        }
        let fields: Vec<_> = fields.collect();
        if let Some(index) = fields.iter().position(|field| *field == "dev") {
            if let Some(interface) = fields.get(index + 1) {
                return Some((*interface).to_string());
            }
        }
    }
    None
}

fn drain_forward_rule(forward_chain: &str, tun_name: &str) -> Vec<String> {
    vec![
        "-I".to_string(),
        forward_chain.to_string(),
        "1".to_string(),
        "-i".to_string(),
        tun_name.to_string(),
        "-m".to_string(),
        "conntrack".to_string(),
        "--ctstate".to_string(),
        "NEW".to_string(),
        "-j".to_string(),
        "DROP".to_string(),
    ]
}

fn client_forward_rules(forward_chain: &str, tun_name: &str, source: &str) -> [Vec<String>; 2] {
    [
        vec![
            "-I".to_string(),
            forward_chain.to_string(),
            "1".to_string(),
            "-i".to_string(),
            tun_name.to_string(),
            "-s".to_string(),
            source.to_string(),
            "-m".to_string(),
            "conntrack".to_string(),
            "--ctstate".to_string(),
            "NEW,ESTABLISHED,RELATED".to_string(),
            "-j".to_string(),
            "ACCEPT".to_string(),
        ],
        vec![
            "-I".to_string(),
            forward_chain.to_string(),
            "1".to_string(),
            "-o".to_string(),
            tun_name.to_string(),
            "-d".to_string(),
            source.to_string(),
            "-m".to_string(),
            "conntrack".to_string(),
            "--ctstate".to_string(),
            "ESTABLISHED,RELATED".to_string(),
            "-j".to_string(),
            "ACCEPT".to_string(),
        ],
    ]
}

fn terminal_forward_drop_rules(forward_chain: &str, tun_name: &str) -> [Vec<String>; 2] {
    [
        vec![
            "-A".to_string(),
            forward_chain.to_string(),
            "-i".to_string(),
            tun_name.to_string(),
            "-j".to_string(),
            "DROP".to_string(),
        ],
        vec![
            "-A".to_string(),
            forward_chain.to_string(),
            "-o".to_string(),
            tun_name.to_string(),
            "-j".to_string(),
            "DROP".to_string(),
        ],
    ]
}

fn nat_masquerade_rule(nat_chain: &str, source: &str, external_interface: &str) -> Vec<String> {
    vec![
        "-A".to_string(),
        nat_chain.to_string(),
        "-s".to_string(),
        source.to_string(),
        "-o".to_string(),
        external_interface.to_string(),
        "-j".to_string(),
        "MASQUERADE".to_string(),
    ]
}

fn chain_name(kind: &str, seed: &str) -> String {
    let mut hash: u32 = 2_166_136_261;
    for byte in seed.bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(16_777_619);
    }
    format!("FKV6{kind}-{hash:08X}")
}

fn host_prefix(address: IpAddr) -> Result<String> {
    match address {
        IpAddr::V4(address) => Ok(format!("{address}/32")),
        IpAddr::V6(address) => Ok(format!("{address}/128")),
    }
}

fn rollback_remaining(deadline: Instant) -> Option<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    (!remaining.is_zero()).then_some(remaining)
}

fn owned_firewall_chains<'a>(
    forward_chain: &'a str,
    nat_chain: &'a str,
) -> [(&'static str, &'static str, &'static str, &'a str); 4] {
    [
        ("iptables", "filter", "FORWARD", forward_chain),
        ("iptables", "nat", "POSTROUTING", nat_chain),
        ("ip6tables", "filter", "FORWARD", forward_chain),
        ("ip6tables", "nat", "POSTROUTING", nat_chain),
    ]
}

fn ip_invocation(ipv6: bool, args: &[&str]) -> CommandInvocation {
    let mut command_args = Vec::with_capacity(args.len() + usize::from(ipv6));
    if ipv6 {
        command_args.push("-6".to_string());
    }
    command_args.extend(args.iter().map(|arg| (*arg).to_string()));
    CommandInvocation {
        program: "ip".to_string(),
        args: command_args,
    }
}

async fn ensure_return_route(
    runner: &dyn ExitCommandRunner,
    tun_name: &str,
    address: IpAddr,
) -> Result<bool> {
    let prefix = host_prefix(address)?;
    let output = runner
        .run(ip_invocation(
            address.is_ipv6(),
            &["route", "show", "exact", &prefix],
        ))
        .await
        .with_context(|| format!("检查 Exit Node 回程路由失败: {prefix}"))?;
    if !output.success {
        anyhow::bail!(
            "检查 Exit Node 回程路由失败: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let existing = String::from_utf8_lossy(&output.stdout);
    if !existing.trim().is_empty() {
        let expected = format!("dev {tun_name}");
        if existing.contains(&expected) {
            return Ok(false);
        }
        anyhow::bail!("回程地址 {prefix} 已被其他网卡占用: {}", existing.trim());
    }

    let output = runner
        .run(ip_invocation(
            address.is_ipv6(),
            &[
                "route",
                "add",
                &prefix,
                "dev",
                tun_name,
                "proto",
                ROUTE_PROTOCOL,
            ],
        ))
        .await
        .with_context(|| format!("添加 Exit Node 回程路由失败: {prefix}"))?;
    if !output.success {
        anyhow::bail!(
            "添加 Exit Node 回程路由失败 ({}): {}",
            prefix,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(true)
}

async fn remove_return_route(
    runner: &dyn ExitCommandRunner,
    tun_name: &str,
    address: IpAddr,
) -> Result<()> {
    let prefix = host_prefix(address)?;
    let output = runner
        .run(ip_invocation(
            address.is_ipv6(),
            &[
                "route",
                "del",
                &prefix,
                "dev",
                tun_name,
                "proto",
                ROUTE_PROTOCOL,
            ],
        ))
        .await
        .with_context(|| format!("删除 Exit Node 回程路由失败: {prefix}"))?;
    if !output.success {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("No such process")
            || stderr.contains("Cannot find device")
            || stderr.contains("No such file or directory")
        {
            return Ok(());
        }
        anyhow::bail!(
            "删除 Exit Node 回程路由失败 ({}): {}",
            prefix,
            stderr.trim()
        );
    }
    Ok(())
}

fn remove_return_route_sync(
    runner: &dyn ExitCommandRunner,
    tun_name: &str,
    address: IpAddr,
) -> Result<()> {
    let prefix = host_prefix(address)?;
    let output = runner
        .run_sync(ip_invocation(
            address.is_ipv6(),
            &[
                "route",
                "del",
                &prefix,
                "dev",
                tun_name,
                "proto",
                ROUTE_PROTOCOL,
            ],
        ))
        .with_context(|| format!("删除 Exit Node 回程路由失败: {prefix}"))?;
    if !output.success {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("No such process")
            || stderr.contains("Cannot find device")
            || stderr.contains("No such file or directory")
        {
            return Ok(());
        }
        anyhow::bail!(
            "删除 Exit Node 回程路由失败 ({}): {}",
            prefix,
            stderr.trim()
        );
    }
    Ok(())
}

async fn purge_stale_chains_for_tun(
    runner: &dyn ExitCommandRunner,
    tun_name: &str,
    deadline: Instant,
) -> Result<()> {
    let forward_chain = chain_name("F", tun_name);
    let nat_chain = chain_name("N", tun_name);
    for (program, table, builtin, chain) in [
        ("iptables", "filter", "FORWARD", forward_chain.as_str()),
        ("iptables", "nat", "POSTROUTING", nat_chain.as_str()),
        ("ip6tables", "filter", "FORWARD", forward_chain.as_str()),
        ("ip6tables", "nat", "POSTROUTING", nat_chain.as_str()),
    ] {
        cleanup_iptables_chain_bounded(runner, program, table, builtin, chain, deadline)
            .await
            .with_context(|| format!("清理 {program} {table} 残留链 {chain} 失败"))?;
    }
    Ok(())
}

async fn purge_stale_return_routes_for_tun(
    runner: &dyn ExitCommandRunner,
    tun_name: &str,
    deadline: Instant,
) -> Result<()> {
    for ipv6 in [false, true] {
        let Some(remaining) = rollback_remaining(deadline) else {
            anyhow::bail!("清理 Exit Node 残留回程路由超过总期限");
        };
        let invocation = ip_invocation(
            ipv6,
            &[
                "route",
                "flush",
                "table",
                "main",
                "proto",
                ROUTE_PROTOCOL,
                "dev",
                tun_name,
            ],
        );
        let output = timeout(remaining.min(COMMAND_TIMEOUT), runner.run(invocation))
            .await
            .map_err(|_| anyhow::anyhow!("清理 Exit Node 残留回程路由超过期限"))?
            .context("清理 Exit Node 残留回程路由时无法执行 ip 命令")?;
        if !output.success {
            anyhow::bail!(
                "清理 Exit Node 残留回程路由失败: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
    }
    Ok(())
}

async fn cleanup_iptables_chain_bounded(
    runner: &dyn ExitCommandRunner,
    program: &str,
    table: &str,
    builtin: &str,
    chain: &str,
    deadline: Instant,
) -> Result<()> {
    let mut failures = Vec::new();
    for _ in 0..MAX_STALE_JUMP_RULES {
        match run_iptables_with_deadline(
            runner,
            program,
            Some(table),
            &["-D", builtin, "-j", chain],
            deadline,
        )
        .await
        {
            Ok(()) => {}
            Err(error) if is_missing_firewall_resource(&error) => break,
            Err(error) => {
                failures.push(format!("删除跳转规则失败: {error:#}"));
                break;
            }
        }
    }

    for args in [["-F", chain], ["-X", chain]] {
        match run_iptables_with_deadline(runner, program, Some(table), &args, deadline).await {
            Ok(()) => {}
            Err(error) if is_missing_firewall_resource(&error) => {}
            Err(error) => failures.push(format!("{} {} 失败: {error:#}", args[0], chain)),
        }
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(anyhow::anyhow!("{}", failures.join("; ")))
    }
}

async fn run_iptables_with_deadline(
    runner: &dyn ExitCommandRunner,
    program: &str,
    table: Option<&str>,
    args: &[&str],
    deadline: Instant,
) -> Result<()> {
    let Some(remaining) = rollback_remaining(deadline) else {
        anyhow::bail!("防火墙清理超过总期限");
    };
    timeout(
        remaining.min(COMMAND_TIMEOUT),
        run_iptables(runner, program, table, args),
    )
    .await
    .map_err(|_| anyhow::anyhow!("{program} {} 超过期限", args.join(" ")))?
}

fn cleanup_iptables_chain_sync(
    runner: &dyn ExitCommandRunner,
    program: &str,
    table: &str,
    builtin: &str,
    chain: &str,
) -> Result<()> {
    let mut failures = Vec::new();
    for _ in 0..MAX_STALE_JUMP_RULES {
        match run_iptables_sync(runner, program, Some(table), &["-D", builtin, "-j", chain]) {
            Ok(()) => {}
            Err(error) if is_missing_firewall_resource(&error) => break,
            Err(error) => {
                failures.push(format!("删除跳转规则失败: {error:#}"));
                break;
            }
        }
    }
    for args in [["-F", chain], ["-X", chain]] {
        if let Err(error) = run_iptables_sync(runner, program, Some(table), &args) {
            if !is_missing_firewall_resource(&error) {
                failures.push(format!("{} {} 失败: {error:#}", args[0], chain));
            }
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(anyhow::anyhow!("{}", failures.join("; ")))
    }
}

fn is_missing_firewall_resource(error: &anyhow::Error) -> bool {
    let message = format!("{error:#}");
    message.contains("No chain/target/match")
        || message.contains("Bad rule (does a matching rule exist")
        || message.contains("No such file or directory")
        // iptables-nft (RHEL/CentOS 9, modern Debian/Ubuntu) reports a missing
        // user chain as "Chain 'NAME' does not exist" instead of the legacy
        // "No chain/target/match" wording. Treat it as an already-absent
        // resource so first-run stale purges and idempotent cleanup succeed.
        || (message.contains("Chain '") && message.contains("does not exist"))
}

async fn run_iptables(
    runner: &dyn ExitCommandRunner,
    program: &str,
    table: Option<&str>,
    args: &[&str],
) -> Result<()> {
    let invocation = iptables_invocation(program, table, args);
    let output = runner.run(invocation).await?;
    if output.success {
        return Ok(());
    }
    anyhow::bail!(
        "{program} {} 失败: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    )
}

fn iptables_invocation(program: &str, table: Option<&str>, args: &[&str]) -> CommandInvocation {
    let mut command_args = vec!["-w".to_string(), IPTABLES_WAIT_SECONDS.to_string()];
    if let Some(table) = table {
        command_args.push("-t".to_string());
        command_args.push(table.to_string());
    }
    command_args.extend(args.iter().map(|arg| (*arg).to_string()));
    CommandInvocation {
        program: program.to_string(),
        args: command_args,
    }
}

fn iptables_delete_args(rule: &IptablesRule) -> Vec<String> {
    let mut args = rule.args.clone();
    match args.first().map(String::as_str) {
        Some("-A") => args[0] = "-D".to_string(),
        Some("-I") if args.len() >= 3 => {
            args[0] = "-D".to_string();
            // -I CHAIN POSITION MATCHES... -> -D CHAIN MATCHES...
            args.remove(2);
        }
        _ => {}
    }
    args
}

async fn run_iptables_delete(runner: &dyn ExitCommandRunner, rule: &IptablesRule) -> Result<()> {
    let args = iptables_delete_args(rule);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_iptables(runner, rule.program, rule.table, &refs).await
}

fn run_iptables_sync(
    runner: &dyn ExitCommandRunner,
    program: &str,
    table: Option<&str>,
    args: &[&str],
) -> Result<()> {
    let output = runner.run_sync(iptables_invocation(program, table, args))?;
    if output.success {
        return Ok(());
    }
    anyhow::bail!(
        "{program} {} 失败: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    )
}

fn run_iptables_sync_delete(runner: &dyn ExitCommandRunner, rule: &IptablesRule) -> Result<()> {
    let args = iptables_delete_args(rule);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_iptables_sync(runner, rule.program, rule.table, &refs)
}

fn ensure_sysctl(runner: &dyn ExitCommandRunner, path: &str) -> Result<bool> {
    let previous = runner
        .read_file(path)
        .with_context(|| format!("读取内核参数失败: {path}"))?
        .trim()
        .to_string();
    if previous == "1" {
        return Ok(false);
    }
    runner
        .write_file(path, b"1\n")
        .with_context(|| format!("开启内核转发失败: {path}"))?;
    Ok(true)
}

fn restore_sysctl(runner: &dyn ExitCommandRunner, path: &str) -> Result<()> {
    runner
        .write_file(path, b"0\n")
        .with_context(|| format!("恢复内核转发参数失败: {path}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeCommandRunner {
        async_runs: Mutex<Vec<CommandInvocation>>,
        sync_runs: Mutex<Vec<CommandInvocation>>,
        files: Mutex<HashMap<String, String>>,
        async_failures: Mutex<HashMap<CommandInvocation, Vec<u8>>>,
        async_hangs: Mutex<HashSet<CommandInvocation>>,
        sync_failures: Mutex<HashSet<CommandInvocation>>,
    }

    impl FakeCommandRunner {
        fn with_sysctl(value: &str) -> Self {
            let runner = Self::default();
            for path in [
                "/proc/sys/net/ipv4/ip_forward",
                "/proc/sys/net/ipv6/conf/all/forwarding",
            ] {
                runner
                    .files
                    .lock()
                    .expect("fake filesystem lock")
                    .insert(path.to_string(), value.to_string());
            }
            runner
        }

        fn fail_async(&self, invocation: CommandInvocation) {
            self.async_failures
                .lock()
                .expect("async failures lock")
                .insert(invocation, b"injected command failure".to_vec());
        }

        fn fail_async_with(&self, invocation: CommandInvocation, stderr: &str) {
            self.async_failures
                .lock()
                .expect("async failures lock")
                .insert(invocation, stderr.as_bytes().to_vec());
        }

        fn hang_async(&self, invocation: CommandInvocation) {
            self.async_hangs
                .lock()
                .expect("async hangs lock")
                .insert(invocation);
        }

        fn async_runs(&self) -> Vec<CommandInvocation> {
            self.async_runs.lock().expect("async runs lock").clone()
        }

        fn sync_runs(&self) -> Vec<CommandInvocation> {
            self.sync_runs.lock().expect("sync runs lock").clone()
        }

        fn file(&self, path: &str) -> Option<String> {
            self.files
                .lock()
                .expect("fake filesystem lock")
                .get(path)
                .cloned()
        }
    }

    impl ExitCommandRunner for FakeCommandRunner {
        fn run(&self, invocation: CommandInvocation) -> CommandFuture<'_> {
            Box::pin(async move {
                self.async_runs
                    .lock()
                    .expect("async runs lock")
                    .push(invocation.clone());
                if self
                    .async_hangs
                    .lock()
                    .expect("async hangs lock")
                    .contains(&invocation)
                {
                    std::future::pending::<()>().await;
                }
                let failure = self
                    .async_failures
                    .lock()
                    .expect("async failures lock")
                    .remove(&invocation);
                Ok(CommandResult {
                    success: failure.is_none(),
                    stdout: Vec::new(),
                    stderr: failure.unwrap_or_default(),
                })
            })
        }

        fn run_sync(&self, invocation: CommandInvocation) -> Result<CommandResult> {
            self.sync_runs
                .lock()
                .expect("sync runs lock")
                .push(invocation.clone());
            let failed = self
                .sync_failures
                .lock()
                .expect("sync failures lock")
                .remove(&invocation);
            Ok(CommandResult {
                success: !failed,
                stdout: Vec::new(),
                stderr: if failed {
                    b"injected command failure".to_vec()
                } else {
                    Vec::new()
                },
            })
        }

        fn read_file(&self, path: &str) -> Result<String> {
            self.files
                .lock()
                .expect("fake filesystem lock")
                .get(path)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("missing fake file: {path}"))
        }

        fn write_file(&self, path: &str, contents: &[u8]) -> Result<()> {
            self.files.lock().expect("fake filesystem lock").insert(
                path.to_string(),
                String::from_utf8(contents.to_vec()).context("fake UTF-8 file contents")?,
            );
            Ok(())
        }
    }

    fn fake_forwarder(
        runner: Arc<FakeCommandRunner>,
        external_v6_interface: Option<&str>,
    ) -> LinuxExitForwarder {
        let tun_name = "fkexit".to_string();
        LinuxExitForwarder {
            forward_chain: chain_name("F", &tun_name),
            nat_chain: chain_name("N", &tun_name),
            tun_name,
            external_v4_interface: "eth0".to_string(),
            external_v6_interface: external_v6_interface.map(str::to_string),
            clients: HashMap::new(),
            authorized_client_ids: HashSet::new(),
            total_clients: 0,
            draining: false,
            drain_rules: Vec::new(),
            ipv4_forward_changed: false,
            ipv6_forward_changed: false,
            cleaned: false,
            runner,
        }
    }

    fn assert_owned_firewall_cleanup(
        runs: &[CommandInvocation],
        forward_chain: &str,
        nat_chain: &str,
    ) {
        for (program, table, builtin, chain) in [
            ("iptables", "filter", "FORWARD", forward_chain),
            ("iptables", "nat", "POSTROUTING", nat_chain),
            ("ip6tables", "filter", "FORWARD", forward_chain),
            ("ip6tables", "nat", "POSTROUTING", nat_chain),
        ] {
            for args in [
                vec!["-D", builtin, "-j", chain],
                vec!["-F", chain],
                vec!["-X", chain],
            ] {
                assert!(
                    runs.contains(&iptables_invocation(program, Some(table), &args)),
                    "missing {program} {table} rollback: {args:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn ipv6_default_route_distinguishes_absence_and_failed_probe() {
        let runner = FakeCommandRunner::default();
        assert_eq!(default_route_interface(&runner, true).await.unwrap(), None);
        runner.fail_async_with(
            CommandInvocation {
                program: "ip".into(),
                args: ["-6", "route", "show", "default"].map(str::to_owned).into(),
            },
            "permission denied",
        );
        let error = default_route_interface(&runner, true).await.unwrap_err();
        assert!(format!("{error:#}").contains("permission denied"));
    }

    #[test]
    fn default_route_parser_finds_interface() {
        let output = "default via 185.217.110.1 dev eth0 proto static metric 100\n";
        assert_eq!(
            parse_default_route_interface(output),
            Some("eth0".to_string())
        );
        assert_eq!(parse_default_route_interface("10.0.0.0/8 dev eth0\n"), None);
    }

    #[test]
    fn chain_names_are_stable_and_short() {
        let first = chain_name("F", "fkexit");
        let second = chain_name("F", "fkexit");
        assert_eq!(first, second);
        assert_ne!(first, chain_name("F", "fkexit-2"));
        assert!(first.starts_with("FKV6F-"));
        assert!(first.len() <= 28);
    }

    #[test]
    fn client_rules_precede_terminal_tun_drops() {
        let accepted = client_forward_rules("FKV6F-TEST", "fuckipv6", "10.8.0.2/32");
        assert_eq!(accepted[0][0], "-I");
        assert_eq!(accepted[0][2], "1");
        assert!(accepted[0].windows(2).any(|pair| pair == ["-j", "ACCEPT"]));

        let dropped = terminal_forward_drop_rules("FKV6F-TEST", "fuckipv6");
        assert_eq!(dropped[0][0], "-A");
        assert_eq!(dropped[0][2], "-i");
        assert_eq!(dropped[1][2], "-o");
        assert!(dropped
            .iter()
            .all(|rule| rule.ends_with(&["DROP".to_string()])));
    }

    #[test]
    fn inserted_client_rules_are_deleted_without_rule_position() {
        let rule = IptablesRule {
            program: "iptables",
            table: Some("filter"),
            args: client_forward_rules("FKV6F-TEST", "fuckipv6", "10.8.0.2/32")[0].clone(),
        };
        let args = iptables_delete_args(&rule);
        assert_eq!(&args[..3], ["-D", "FKV6F-TEST", "-i"]);
        assert!(!args.contains(&"1".to_string()));
    }

    #[test]
    fn drain_rule_precedes_per_client_accepts() {
        let drain = drain_forward_rule("FKV6F-TEST", "fuckipv6");
        assert_eq!(&drain[..3], ["-I", "FKV6F-TEST", "1"]);
        assert!(drain.windows(2).any(|pair| pair == ["--ctstate", "NEW"]));
        assert!(drain.windows(2).any(|pair| pair == ["-j", "DROP"]));
        let accepted = client_forward_rules("FKV6F-TEST", "fuckipv6", "10.8.0.2/32");
        assert!(accepted[0]
            .windows(2)
            .any(|pair| { pair == ["--ctstate", "NEW,ESTABLISHED,RELATED"] }));
        assert!(accepted[1]
            .windows(2)
            .any(|pair| pair == ["--ctstate", "ESTABLISHED,RELATED"]));
    }

    #[tokio::test]
    async fn drain_rejects_new_clients_but_preserves_existing_flow_resources() {
        let runner = Arc::new(FakeCommandRunner::default());
        let mut forwarder = fake_forwarder(runner.clone(), Some("eth0"));
        let client = VirtualIps::dual_stack(
            "10.8.0.2".parse().expect("valid IPv4"),
            "fd00::2".parse().expect("valid IPv6"),
        );
        forwarder
            .allow_client("peer-1", &client)
            .await
            .expect("authorize existing client");
        let existing_rules = forwarder
            .clients
            .get("peer-1")
            .expect("existing client state")
            .rules
            .clone();

        forwarder.begin_drain().await.expect("begin drain");
        assert!(forwarder.is_draining());
        assert_eq!(
            forwarder
                .clients
                .get("peer-1")
                .expect("existing client state")
                .rules,
            existing_rules,
            "draining must not remove established-flow or NAT rules"
        );
        let runs = runner.async_runs();
        for program in ["iptables", "ip6tables"] {
            let drain = drain_forward_rule(&forwarder.forward_chain, &forwarder.tun_name);
            let refs: Vec<&str> = drain.iter().map(String::as_str).collect();
            assert!(runs.contains(&iptables_invocation(program, Some("filter"), &refs)));
        }

        forwarder
            .allow_client("peer-1", &client)
            .await
            .expect("existing client keeps established flow resources during drain");

        let rejected = forwarder
            .allow_client(
                "peer-2",
                &VirtualIps::from_ipv4("10.8.0.3".parse().expect("valid IPv4")),
            )
            .await
            .expect_err("draining must reject new client authorization");
        assert!(format!("{rejected:#}").contains("正在排空"));

        let run_count = runner.async_runs().len();
        forwarder
            .begin_drain()
            .await
            .expect("repeated drain is idempotent");
        assert_eq!(runner.async_runs().len(), run_count);

        forwarder.cancel_drain().await.expect("cancel drain");
        assert!(!forwarder.is_draining());
        let runs = runner.async_runs();
        for program in ["iptables", "ip6tables"] {
            let drain = drain_forward_rule(&forwarder.forward_chain, &forwarder.tun_name);
            let deleted = iptables_delete_args(&IptablesRule {
                program: if program == "iptables" {
                    "iptables"
                } else {
                    "ip6tables"
                },
                table: Some("filter"),
                args: drain,
            });
            let refs: Vec<&str> = deleted.iter().map(String::as_str).collect();
            assert!(runs.contains(&iptables_invocation(program, Some("filter"), &refs)));
        }
        forwarder
            .allow_client(
                "peer-2",
                &VirtualIps::from_ipv4("10.8.0.3".parse().expect("valid IPv4")),
            )
            .await
            .expect("cancel drain restores new client acceptance");
    }

    #[tokio::test]
    async fn cancel_drain_failure_keeps_the_new_flow_fence() {
        let runner = Arc::new(FakeCommandRunner::default());
        let mut forwarder = fake_forwarder(runner.clone(), Some("eth0"));
        forwarder.begin_drain().await.expect("begin drain");
        let installed_rules = forwarder.drain_rules.clone();
        assert!(!installed_rules.is_empty());
        let failed_rule = installed_rules[0].clone();
        let deleted = iptables_delete_args(&failed_rule);
        let refs = deleted.iter().map(String::as_str).collect::<Vec<_>>();
        runner.fail_async(iptables_invocation(
            failed_rule.program,
            Some("filter"),
            &refs,
        ));

        let error = forwarder
            .cancel_drain()
            .await
            .expect_err("delete failure must keep the drain fence observable");
        assert!(format!("{error:#}").contains("撤销 Exit Node 排空规则失败"));
        assert!(forwarder.is_draining());
        assert!(forwarder.drain_rules.contains(&failed_rule));
    }

    #[tokio::test]
    async fn drain_still_fences_ipv6_when_no_default_route_was_detected() {
        let runner = Arc::new(FakeCommandRunner::default());
        let mut forwarder = fake_forwarder(runner.clone(), None);

        forwarder
            .begin_drain()
            .await
            .expect("drain without an IPv6 default route");

        let runs = runner.async_runs();
        let drain = drain_forward_rule(&forwarder.forward_chain, &forwarder.tun_name);
        let refs: Vec<&str> = drain.iter().map(String::as_str).collect();
        for program in ["iptables", "ip6tables"] {
            assert!(runs.contains(&iptables_invocation(program, Some("filter"), &refs)));
        }
    }

    #[tokio::test]
    async fn drain_skips_an_absent_ipv6_chain_but_keeps_ipv4_fenced() {
        let runner = Arc::new(FakeCommandRunner::default());
        let mut forwarder = fake_forwarder(runner.clone(), None);
        let drain = drain_forward_rule(&forwarder.forward_chain, &forwarder.tun_name);
        let refs: Vec<&str> = drain.iter().map(String::as_str).collect();
        runner.fail_async_with(
            iptables_invocation("ip6tables", Some("filter"), &refs),
            "No chain/target/match by that name",
        );

        forwarder
            .begin_drain()
            .await
            .expect("absent IPv6 chain must not block an IPv4-only host");
        assert!(forwarder.is_draining());
        assert_eq!(forwarder.drain_rules.len(), 1);
        assert_eq!(forwarder.drain_rules[0].program, "iptables");
    }

    #[tokio::test]
    async fn drain_installation_failure_rolls_back_partial_rules() {
        let runner = Arc::new(FakeCommandRunner::default());
        let mut forwarder = fake_forwarder(runner.clone(), Some("eth0"));
        let drain = drain_forward_rule(&forwarder.forward_chain, &forwarder.tun_name);
        let refs: Vec<&str> = drain.iter().map(String::as_str).collect();
        runner.fail_async(iptables_invocation("ip6tables", Some("filter"), &refs));

        let error = forwarder
            .begin_drain()
            .await
            .expect_err("IPv6 drain rule failure must fail the operation");
        assert!(format!("{error:#}").contains("已撤销部分规则"));
        assert!(!forwarder.is_draining());
        assert!(forwarder.drain_rules.is_empty());

        let deleted = iptables_delete_args(&IptablesRule {
            program: "iptables",
            table: Some("filter"),
            args: drain,
        });
        let refs: Vec<&str> = deleted.iter().map(String::as_str).collect();
        assert!(runner.async_runs().contains(&iptables_invocation(
            "iptables",
            Some("filter"),
            &refs
        )));
    }

    #[tokio::test]
    async fn client_metrics_track_active_and_distinct_totals() {
        let runner = Arc::new(FakeCommandRunner::default());
        let mut forwarder = fake_forwarder(runner, None);
        let first = VirtualIps::from_ipv4("10.8.0.2".parse().expect("valid IPv4"));
        let second = VirtualIps::from_ipv4("10.8.0.3".parse().expect("valid IPv4"));

        forwarder
            .allow_client("peer-1", &first)
            .await
            .expect("authorize first client");
        forwarder
            .allow_client("peer-1", &first)
            .await
            .expect("repeat authorization is idempotent");
        assert_eq!(forwarder.active_clients(), 1);
        assert_eq!(forwarder.total_clients(), 1);

        forwarder
            .allow_client("peer-2", &second)
            .await
            .expect("authorize second client");
        assert_eq!(forwarder.active_clients(), 2);
        assert_eq!(forwarder.total_clients(), 2);

        forwarder
            .remove_client("peer-1")
            .await
            .expect("revoke first client");
        assert_eq!(forwarder.active_clients(), 1);
        assert_eq!(forwarder.total_clients(), 2);
        forwarder
            .remove_client("peer-2")
            .await
            .expect("revoke second client");
        assert_eq!(forwarder.active_clients(), 0);
        assert_eq!(forwarder.total_clients(), 2);
    }

    #[tokio::test]
    async fn stale_purge_covers_both_address_families_and_is_idempotent() {
        let runner = Arc::new(FakeCommandRunner::default());
        let tun_name = "fip6stale";
        let forward_chain = chain_name("F", tun_name);
        let nat_chain = chain_name("N", tun_name);

        LinuxExitForwarder::purge_stale_with_runner(runner.as_ref(), tun_name)
            .await
            .expect("fake host accepts stale cleanup");
        LinuxExitForwarder::purge_stale_with_runner(runner.as_ref(), tun_name)
            .await
            .expect("repeating stale cleanup is idempotent");

        let runs = runner.async_runs();
        for (program, table, builtin, chain) in [
            ("iptables", "filter", "FORWARD", forward_chain.as_str()),
            ("iptables", "nat", "POSTROUTING", nat_chain.as_str()),
            ("ip6tables", "filter", "FORWARD", forward_chain.as_str()),
            ("ip6tables", "nat", "POSTROUTING", nat_chain.as_str()),
        ] {
            for args in [
                vec!["-D", builtin, "-j", chain],
                vec!["-F", chain],
                vec!["-X", chain],
            ] {
                assert!(
                    runs.contains(&iptables_invocation(program, Some(table), &args)),
                    "missing {program} {table} stale cleanup: {args:?}"
                );
            }
        }
        for ipv6 in [false, true] {
            assert!(runs.contains(&ip_invocation(
                ipv6,
                &["route", "flush", "table", "main", "proto", "99", "dev", tun_name,],
            )));
        }
    }

    #[tokio::test]
    async fn stale_purge_accepts_already_missing_firewall_resources() {
        let runner = Arc::new(FakeCommandRunner::default());
        let tun_name = "fip6stale";
        let nat_chain = chain_name("N", tun_name);
        runner.fail_async_with(
            iptables_invocation(
                "ip6tables",
                Some("nat"),
                &["-D", "POSTROUTING", "-j", nat_chain.as_str()],
            ),
            "No chain/target/match by that name.",
        );

        LinuxExitForwarder::purge_stale_with_runner(runner.as_ref(), tun_name)
            .await
            .expect("missing stale firewall resources are already clean");
    }

    #[tokio::test]
    async fn stale_purge_accepts_iptables_nft_missing_chain_wording() {
        let runner = Arc::new(FakeCommandRunner::default());
        let tun_name = "fip6nft";
        let forward_chain = chain_name("F", tun_name);
        let nat_chain = chain_name("N", tun_name);
        // CentOS Stream 9 / RHEL 9 iptables-nft prints this wording when a user
        // chain is absent and a jump into it is deleted.
        runner.fail_async_with(
            iptables_invocation(
                "iptables",
                Some("filter"),
                &["-D", "FORWARD", "-j", forward_chain.as_str()],
            ),
            "iptables v1.8.10 (nf_tables): Chain 'FKV6F-00000000' does not exist",
        );
        runner.fail_async_with(
            iptables_invocation(
                "ip6tables",
                Some("nat"),
                &["-D", "POSTROUTING", "-j", nat_chain.as_str()],
            ),
            "ip6tables v1.8.10 (nf_tables): Chain 'FKV6N-00000000' does not exist",
        );

        LinuxExitForwarder::purge_stale_with_runner(runner.as_ref(), tun_name)
            .await
            .expect("nft missing-chain wording is an already-clean resource");
    }

    #[tokio::test]
    async fn rollback_cleans_both_address_families_without_ipv6_default_route() {
        let runner = Arc::new(FakeCommandRunner::default());
        let mut forwarder = fake_forwarder(runner.clone(), None);
        forwarder.clients.insert(
            "peer-v6".into(),
            ClientForwardState {
                addresses: HashSet::from(["fd00::2".parse().expect("valid IPv6")]),
                owned_routes: vec!["fd00::2".parse().expect("valid IPv6")],
                rules: Vec::new(),
                authorized: true,
            },
        );

        forwarder
            .rollback_async()
            .await
            .expect("async rollback must clean owned IPv6 resources");
        let async_runs = runner.async_runs();
        assert_owned_firewall_cleanup(&async_runs, &forwarder.forward_chain, &forwarder.nat_chain);
        assert!(async_runs.contains(&ip_invocation(
            true,
            &[
                "route",
                "del",
                "fd00::2/128",
                "dev",
                "fkexit",
                "proto",
                "99",
            ],
        )));
        let async_count = async_runs.len();
        forwarder
            .rollback_async()
            .await
            .expect("repeated async rollback is idempotent");
        assert_eq!(runner.async_runs().len(), async_count);

        let runner = Arc::new(FakeCommandRunner::default());
        let mut forwarder = fake_forwarder(runner.clone(), None);
        forwarder.clients.insert(
            "peer-v6".into(),
            ClientForwardState {
                addresses: HashSet::from(["fd00::2".parse().expect("valid IPv6")]),
                owned_routes: vec!["fd00::2".parse().expect("valid IPv6")],
                rules: Vec::new(),
                authorized: true,
            },
        );
        forwarder
            .rollback()
            .expect("sync rollback must clean owned IPv6 resources");
        let sync_runs = runner.sync_runs();
        assert_owned_firewall_cleanup(&sync_runs, &forwarder.forward_chain, &forwarder.nat_chain);
        assert!(sync_runs.contains(&ip_invocation(
            true,
            &[
                "route",
                "del",
                "fd00::2/128",
                "dev",
                "fkexit",
                "proto",
                "99",
            ],
        )));
        let sync_count = sync_runs.len();
        forwarder
            .rollback()
            .expect("repeated sync rollback is idempotent");
        assert_eq!(runner.sync_runs().len(), sync_count);
    }

    #[test]
    fn host_routes_have_family_specific_prefixes() {
        assert_eq!(
            host_prefix("10.8.0.2".parse().unwrap()).unwrap(),
            "10.8.0.2/32"
        );
        assert_eq!(
            host_prefix("fd00::1002".parse().unwrap()).unwrap(),
            "fd00::1002/128"
        );
    }

    #[tokio::test]
    async fn forwarding_nat_and_cleanup_install_the_owned_resources() {
        let runner = Arc::new(FakeCommandRunner::with_sysctl("0\n"));
        let mut forwarder = fake_forwarder(runner.clone(), None);

        forwarder
            .install_resources()
            .await
            .expect("fake host must accept forwarding installation");
        assert_eq!(
            runner.file("/proc/sys/net/ipv4/ip_forward").as_deref(),
            Some("1\n")
        );

        let virtual_ips = VirtualIps::from_ipv4("10.8.0.2".parse().expect("valid IPv4"));
        forwarder
            .allow_client("peer-1", &virtual_ips)
            .await
            .expect("fake host must accept client authorization");

        let async_runs = runner.async_runs();
        for expected in [
            iptables_invocation(
                "iptables",
                Some("filter"),
                &["-N", &forwarder.forward_chain],
            ),
            iptables_invocation("iptables", Some("nat"), &["-N", &forwarder.nat_chain]),
            iptables_invocation(
                "iptables",
                Some("filter"),
                &["-I", "FORWARD", "1", "-j", &forwarder.forward_chain],
            ),
            iptables_invocation(
                "iptables",
                Some("nat"),
                &["-I", "POSTROUTING", "1", "-j", &forwarder.nat_chain],
            ),
            iptables_invocation(
                "iptables",
                Some("nat"),
                &[
                    "-A",
                    &forwarder.nat_chain,
                    "-s",
                    "10.8.0.2/32",
                    "-o",
                    "eth0",
                    "-j",
                    "MASQUERADE",
                ],
            ),
        ] {
            assert!(
                async_runs.contains(&expected),
                "missing installed command: {expected:?}"
            );
        }

        forwarder.rollback().expect("rollback loopback forwarder");
        assert_eq!(
            runner.file("/proc/sys/net/ipv4/ip_forward").as_deref(),
            Some("0\n")
        );
        let sync_runs = runner.sync_runs();
        let first_client_rule = IptablesRule {
            program: "iptables",
            table: Some("filter"),
            args: client_forward_rules(
                &forwarder.forward_chain,
                &forwarder.tun_name,
                "10.8.0.2/32",
            )[0]
            .clone(),
        };
        let delete_args = iptables_delete_args(&first_client_rule);
        let delete_refs = delete_args.iter().map(String::as_str).collect::<Vec<_>>();
        assert!(sync_runs.contains(&iptables_invocation(
            "iptables",
            Some("filter"),
            &delete_refs,
        )));
        assert!(sync_runs.contains(&ip_invocation(
            false,
            &[
                "route",
                "del",
                "10.8.0.2/32",
                "dev",
                "fkexit",
                "proto",
                "99",
            ],
        )));
        assert!(sync_runs.contains(&iptables_invocation(
            "iptables",
            Some("filter"),
            &["-X", &forwarder.forward_chain],
        )));
        assert!(sync_runs.contains(&iptables_invocation(
            "iptables",
            Some("nat"),
            &["-X", &forwarder.nat_chain],
        )));
    }

    #[tokio::test]
    async fn forwarding_install_failure_rolls_back_chains_and_sysctl_once() {
        let runner = Arc::new(FakeCommandRunner::with_sysctl("0\n"));
        let mut forwarder = fake_forwarder(runner.clone(), None);
        runner.fail_async(iptables_invocation(
            "iptables",
            Some("nat"),
            &["-N", &forwarder.nat_chain],
        ));

        let error = forwarder
            .install_resources()
            .await
            .expect_err("injected NAT chain creation failure must abort installation");
        assert!(format!("{error:#}").contains("injected command failure"));

        let async_runs = runner.async_runs();
        for expected in [
            iptables_invocation(
                "iptables",
                Some("filter"),
                &["-D", "FORWARD", "-j", &forwarder.forward_chain],
            ),
            iptables_invocation(
                "iptables",
                Some("filter"),
                &["-F", &forwarder.forward_chain],
            ),
            iptables_invocation(
                "iptables",
                Some("filter"),
                &["-X", &forwarder.forward_chain],
            ),
            iptables_invocation(
                "iptables",
                Some("nat"),
                &["-D", "POSTROUTING", "-j", &forwarder.nat_chain],
            ),
            iptables_invocation("iptables", Some("nat"), &["-F", &forwarder.nat_chain]),
            iptables_invocation("iptables", Some("nat"), &["-X", &forwarder.nat_chain]),
        ] {
            assert!(
                async_runs.contains(&expected),
                "missing rollback command: {expected:?}"
            );
        }
        assert_eq!(
            runner.file("/proc/sys/net/ipv4/ip_forward").as_deref(),
            Some("0\n")
        );

        let cleanup_count = async_runs.len();
        forwarder
            .rollback_async()
            .await
            .expect("completed rollback must be idempotent");
        assert_eq!(runner.async_runs().len(), cleanup_count);
    }

    #[tokio::test]
    async fn exit_rollback_failure_preserves_ownership_and_can_be_retried() {
        let runner = Arc::new(FakeCommandRunner::default());
        let mut forwarder = fake_forwarder(runner.clone(), None);
        let rule = IptablesRule {
            program: "iptables",
            table: Some("filter"),
            args: client_forward_rules(
                &forwarder.forward_chain,
                &forwarder.tun_name,
                "10.8.0.2/32",
            )[0]
            .clone(),
        };
        let delete_args = iptables_delete_args(&rule);
        let delete_refs = delete_args.iter().map(String::as_str).collect::<Vec<_>>();
        runner.fail_async(iptables_invocation(
            "iptables",
            Some("filter"),
            &delete_refs,
        ));
        forwarder.clients.insert(
            "peer-1".to_string(),
            ClientForwardState {
                addresses: HashSet::from(["10.8.0.2".parse().expect("valid IPv4")]),
                owned_routes: Vec::new(),
                rules: vec![rule.clone()],
                authorized: true,
            },
        );

        forwarder
            .rollback_async()
            .await
            .expect_err("injected rule deletion failure must retain ownership");
        let retained = forwarder
            .clients
            .get("peer-1")
            .expect("failed rule must remain owned");
        assert_eq!(retained.rules, vec![rule]);
        assert!(!forwarder.cleaned);

        forwarder
            .rollback_async()
            .await
            .expect("a later rollback must retry retained resources");
        assert!(forwarder.clients.is_empty());
        assert!(forwarder.cleaned);
    }

    #[tokio::test]
    async fn exit_rollback_timeout_preserves_ownership() {
        let runner = Arc::new(FakeCommandRunner::default());
        let mut forwarder = fake_forwarder(runner.clone(), None);
        let rule = IptablesRule {
            program: "iptables",
            table: Some("filter"),
            args: client_forward_rules(
                &forwarder.forward_chain,
                &forwarder.tun_name,
                "10.8.0.2/32",
            )[0]
            .clone(),
        };
        let delete_args = iptables_delete_args(&rule);
        let delete_refs = delete_args.iter().map(String::as_str).collect::<Vec<_>>();
        runner.hang_async(iptables_invocation(
            "iptables",
            Some("filter"),
            &delete_refs,
        ));
        forwarder.clients.insert(
            "peer-1".to_string(),
            ClientForwardState {
                addresses: HashSet::from(["10.8.0.2".parse().expect("valid IPv4")]),
                owned_routes: Vec::new(),
                rules: vec![rule.clone()],
                authorized: true,
            },
        );

        forwarder
            .rollback_async_bounded(Duration::from_millis(50))
            .await
            .expect_err("a hung deletion must hit the rollback deadline");
        let retained = forwarder
            .clients
            .get("peer-1")
            .expect("timed-out rule must remain owned");
        assert_eq!(retained.rules, vec![rule]);
        assert!(!forwarder.cleaned);
    }

    #[tokio::test]
    async fn exit_rollback_treats_missing_firewall_resources_as_removed() {
        let runner = Arc::new(FakeCommandRunner::default());
        let mut forwarder = fake_forwarder(runner.clone(), None);
        let rule = IptablesRule {
            program: "iptables",
            table: Some("filter"),
            args: client_forward_rules(
                &forwarder.forward_chain,
                &forwarder.tun_name,
                "10.8.0.2/32",
            )[0]
            .clone(),
        };
        let delete_args = iptables_delete_args(&rule);
        let delete_refs = delete_args.iter().map(String::as_str).collect::<Vec<_>>();
        runner.fail_async_with(
            iptables_invocation("iptables", Some("filter"), &delete_refs),
            "Bad rule (does a matching rule exist in that chain?).",
        );
        forwarder.clients.insert(
            "peer-1".to_string(),
            ClientForwardState {
                addresses: HashSet::from(["10.8.0.2".parse().expect("valid IPv4")]),
                owned_routes: Vec::new(),
                rules: vec![rule],
                authorized: true,
            },
        );

        forwarder
            .rollback_async()
            .await
            .expect("an already-missing firewall rule must not block cleanup");
        assert!(forwarder.clients.is_empty());
        assert!(forwarder.cleaned);
    }

    #[tokio::test]
    async fn client_rule_failure_rolls_back_prior_rules_and_return_route() {
        let runner = Arc::new(FakeCommandRunner::default());
        let mut forwarder = fake_forwarder(runner.clone(), None);
        let rules =
            client_forward_rules(&forwarder.forward_chain, &forwarder.tun_name, "10.8.0.2/32");
        let second_rule_args = rules[1].iter().map(String::as_str).collect::<Vec<_>>();
        runner.fail_async(iptables_invocation(
            "iptables",
            Some("filter"),
            &second_rule_args,
        ));
        let virtual_ips = VirtualIps::from_ipv4("10.8.0.2".parse().expect("valid IPv4"));

        forwarder
            .allow_client("peer-1", &virtual_ips)
            .await
            .expect_err("injected second client rule failure must abort authorization");

        let first_rule = IptablesRule {
            program: "iptables",
            table: Some("filter"),
            args: rules[0].clone(),
        };
        let delete_args = iptables_delete_args(&first_rule);
        let delete_refs = delete_args.iter().map(String::as_str).collect::<Vec<_>>();
        let expected_delete = iptables_invocation("iptables", Some("filter"), &delete_refs);
        let expected_route_delete = ip_invocation(
            false,
            &[
                "route",
                "del",
                "10.8.0.2/32",
                "dev",
                "fkexit",
                "proto",
                "99",
            ],
        );
        let async_runs = runner.async_runs();
        assert_eq!(
            async_runs.get(async_runs.len().saturating_sub(2)),
            Some(&expected_delete)
        );
        assert_eq!(async_runs.last(), Some(&expected_route_delete));
        assert!(forwarder.clients.is_empty());
    }

    fn require_privileged_netns_topology() {
        assert_eq!(
            std::env::var("FUCKIPV6_EXIT_NETNS_TOPOLOGY").as_deref(),
            Ok("1"),
            "run this ignored test through scripts/test-exit-node-netns.sh"
        );
    }

    fn command_output(program: &str, args: &[&str]) -> std::process::Output {
        std::process::Command::new(program)
            .args(args)
            .output()
            .unwrap_or_else(|error| panic!("failed to execute {program}: {error}"))
    }

    fn command_stdout(program: &str, args: &[&str]) -> String {
        let output = command_output(program, args);
        assert!(
            output.status.success(),
            "{program} {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    fn iptables_stdout(table: &str, args: &[&str]) -> String {
        let mut command_args = vec!["-w", "5", "-t", table];
        command_args.extend_from_slice(args);
        command_stdout("iptables", &command_args)
    }

    fn iptables_succeeds(table: &str, args: &[&str]) -> bool {
        let mut command_args = vec!["-w", "5", "-t", table];
        command_args.extend_from_slice(args);
        command_output("iptables", &command_args).status.success()
    }

    fn ipv4_forwarding() -> String {
        std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .expect("read IPv4 forwarding sysctl")
            .trim()
            .to_string()
    }

    fn ping_upstream() -> std::process::Output {
        let client_netns = std::env::var("FUCKIPV6_EXIT_NETNS_CLIENT")
            .expect("the privileged netns runner must provide the client namespace name");
        command_output(
            "ip",
            &[
                "netns",
                "exec",
                &client_netns,
                "ping",
                "-c",
                "1",
                "-W",
                "2",
                "198.51.100.10",
            ],
        )
    }

    fn assert_exit_resources_absent(tun_name: &str) {
        let forward_chain = chain_name("F", tun_name);
        let nat_chain = chain_name("N", tun_name);

        assert!(!iptables_succeeds("filter", &["-S", &forward_chain]));
        assert!(!iptables_succeeds("nat", &["-S", &nat_chain]));
        assert!(!iptables_stdout("filter", &["-S", "FORWARD"]).contains(&forward_chain));
        assert!(!iptables_stdout("nat", &["-S", "POSTROUTING"]).contains(&nat_chain));

        let route = command_stdout("ip", &["route", "show", "exact", "10.0.0.2/32"]);
        assert!(!route.contains(&format!("dev {tun_name}")));
        assert_eq!(ipv4_forwarding(), "0");
    }

    #[tokio::test]
    #[ignore = "requires the isolated privileged topology from scripts/test-exit-node-netns.sh"]
    async fn linux_netns_forwarding_nat_revocation_and_cleanup_are_effective() {
        require_privileged_netns_topology();
        assert_eq!(ipv4_forwarding(), "0");

        let config = ExitNodeConfig {
            enabled: true,
            ..ExitNodeConfig::default()
        };
        let mut forwarder = LinuxExitForwarder::install(&config, "fip6tun")
            .await
            .expect("install Exit Node forwarding in the isolated namespace")
            .expect("enabled Exit Node configuration must produce a forwarder");
        assert_eq!(ipv4_forwarding(), "1");
        assert_eq!(forwarder.external_v4_interface, "fip6out");
        assert!(forwarder.supports("198.51.100.10".parse().unwrap()));

        let client = VirtualIps::from_ipv4("10.0.0.2".parse().expect("valid client IPv4"));
        forwarder
            .allow_client("netns-client", &client)
            .await
            .expect("authorize the netns client");

        let filter_rules = iptables_stdout("filter", &["-S", &forwarder.forward_chain]);
        assert_eq!(filter_rules.matches("-j ACCEPT").count(), 2);
        assert!(filter_rules.contains("-i fip6tun"));
        assert!(filter_rules.contains("-o fip6tun"));
        assert!(filter_rules.contains("-s 10.0.0.2/32"));
        assert!(filter_rules.contains("-d 10.0.0.2/32"));

        let nat_rules = iptables_stdout("nat", &["-S", &forwarder.nat_chain]);
        assert!(nat_rules.contains("-s 10.0.0.2/32 -o fip6out -j MASQUERADE"));
        assert!(iptables_stdout("filter", &["-S", "FORWARD"]).contains(&forwarder.forward_chain));
        assert!(iptables_stdout("nat", &["-S", "POSTROUTING"]).contains(&forwarder.nat_chain));
        let return_route = command_stdout("ip", &["route", "show", "exact", "10.0.0.2/32"]);
        let has_owned_route_protocol =
            return_route.contains("proto 99") || return_route.contains("proto openr");
        assert!(
            return_route.contains("10.0.0.2")
                && return_route.contains("dev fip6tun")
                && has_owned_route_protocol,
            "unexpected return route: {return_route:?}"
        );

        let forwarded = ping_upstream();
        assert!(
            forwarded.status.success(),
            "client traffic did not traverse forwarding and NAT: {}{}",
            String::from_utf8_lossy(&forwarded.stdout),
            String::from_utf8_lossy(&forwarded.stderr)
        );

        forwarder
            .remove_client("netns-client")
            .await
            .expect("revoke the netns client");
        assert!(
            !ping_upstream().status.success(),
            "revoked client traffic still traversed the Exit Node"
        );

        forwarder.rollback().expect("rollback loopback forwarder");
        forwarder
            .rollback()
            .expect("repeat rollback loopback forwarder");
        assert_exit_resources_absent("fip6tun");
    }

    #[tokio::test]
    #[ignore = "requires the isolated privileged topology from scripts/test-exit-node-netns.sh"]
    async fn linux_netns_install_failure_rolls_back_kernel_state() {
        require_privileged_netns_topology();
        assert_eq!(ipv4_forwarding(), "0");

        let config = ExitNodeConfig {
            enabled: true,
            ..ExitNodeConfig::default()
        };
        let error = LinuxExitForwarder::install(&config, "fip6tun")
            .await
            .expect_err("the PATH wrapper must fail the POSTROUTING jump installation");
        assert!(
            format!("{error:#}").contains("injected POSTROUTING failure"),
            "unexpected installation error: {error:#}"
        );

        assert_exit_resources_absent("fip6tun");
    }
}
