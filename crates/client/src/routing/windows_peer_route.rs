//! Windows peer host routes: keep authenticated peer virtual addresses on the
//! TUN interface while the physical peer endpoints stay on the physical path.

use anyhow::{anyhow, bail, Context, Result};
use fuckipv6_common::VirtualIps;
use ipnet::IpNet;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;
use tokio::time::Instant;

use super::windows_route::{
    add_route, delete_route, family_of_address, host_network, interface_luid_and_index,
    route_table_entries, WindowsRoute, ROUTE_METRIC_TUN,
};

#[derive(Debug, Clone)]
struct PeerRouteLease {
    route: WindowsRoute,
    owners: BTreeSet<String>,
    owned: bool,
}

pub(crate) struct WindowsPeerRouteManager {
    tun_name: String,
    tun_interface: Option<(u64, u32)>,
    peers: BTreeMap<String, BTreeSet<IpAddr>>,
    routes: BTreeMap<IpAddr, PeerRouteLease>,
}

impl WindowsPeerRouteManager {
    pub(crate) fn new(tun_name: impl Into<String>) -> Self {
        Self {
            tun_name: tun_name.into(),
            tun_interface: None,
            peers: BTreeMap::new(),
            routes: BTreeMap::new(),
        }
    }

    fn interface(&mut self) -> Result<(u64, u32)> {
        if let Some(interface) = self.tun_interface {
            return Ok(interface);
        }
        let interface = interface_luid_and_index(&self.tun_name)
            .with_context(|| format!("无法解析 Windows TUN 接口 {}", self.tun_name))?;
        self.tun_interface = Some(interface);
        Ok(interface)
    }

    pub(crate) async fn sync_peer(&mut self, client_id: &str, virtual_ips: &VirtualIps) -> Result<()> {
        let desired = peer_route_addresses(virtual_ips);
        let previous = self.peers.get(client_id).cloned().unwrap_or_default();

        let mut acquired: Vec<IpAddr> = Vec::new();
        let mut failure: Option<anyhow::Error> = None;
        for address in desired.difference(&previous) {
            if let Err(error) = self.acquire(*address, client_id) {
                failure = Some(error);
                break;
            }
            acquired.push(*address);
        }
        if let Some(error) = failure {
            for address in acquired.into_iter().rev() {
                if let Err(release_error) = self.release(address, client_id) {
                    tracing::warn!(%address, error = %format!("{release_error:#}"), "回滚对端虚拟地址路由失败");
                }
            }
            return Err(error).with_context(|| format!("无法为对端 {client_id} 安装虚拟地址路由"));
        }

        let mut failed_addresses = BTreeSet::new();
        let mut release_error: Option<anyhow::Error> = None;
        for address in previous.difference(&desired) {
            if let Err(error) = self.release(*address, client_id) {
                failed_addresses.insert(*address);
                if release_error.is_none() {
                    release_error = Some(error);
                }
            }
        }
        if let Some(error) = release_error {
            let mut retained: BTreeSet<IpAddr> = desired.clone();
            retained.extend(failed_addresses);
            self.peers.insert(client_id.to_string(), retained);
            return Err(error).with_context(|| format!("部分旧对端虚拟地址路由未能删除 ({client_id})"));
        }
        self.peers.insert(client_id.to_string(), desired);
        Ok(())
    }

    fn acquire(&mut self, address: IpAddr, owner: &str) -> Result<()> {
        if let Some(lease) = self.routes.get_mut(&address) {
            lease.owners.insert(owner.to_string());
            return Ok(());
        }
        let (tun_luid, tun_index) = self.interface()?;
        let destination = host_network(address)?;
        let rows = route_table_entries(family_of_address(&address))?;
        let owned = match rows.iter().find(|row| row.destination == destination) {
            Some(row) if row.interface_luid == tun_luid => false,
            Some(_) => bail!("虚拟地址 {destination} 已被其他网卡占用"),
            None => {
                let route = WindowsRoute::direct(destination, tun_luid, tun_index, ROUTE_METRIC_TUN);
                let created = add_route(&route)?;
                if !created {
                    let rows = route_table_entries(family_of_address(&address))?;
                    if !rows
                        .iter()
                        .any(|row| row.destination == destination && row.interface_luid == tun_luid)
                    {
                        bail!("虚拟地址 {destination} 已被其他网卡占用");
                    }
                }
                created
            }
        };
        let route = WindowsRoute::direct(destination, tun_luid, tun_index, ROUTE_METRIC_TUN);
        let mut owners = BTreeSet::new();
        owners.insert(owner.to_string());
        self.routes.insert(
            address,
            PeerRouteLease {
                route,
                owners,
                owned,
            },
        );
        Ok(())
    }

    fn release(&mut self, address: IpAddr, owner: &str) -> Result<()> {
        let Some(lease) = self.routes.get_mut(&address) else {
            return Ok(());
        };
        lease.owners.remove(owner);
        if !lease.owners.is_empty() {
            return Ok(());
        }
        if lease.owned {
            let lease = self.routes.remove(&address).expect("checked above");
            if let Err(error) = delete_route(&lease.route) {
                self.routes.insert(address, lease);
                return Err(error);
            }
        } else {
            self.routes.remove(&address);
        }
        Ok(())
    }

    pub(crate) async fn remove_peer(&mut self, client_id: &str) -> Result<()> {
        let Some(addresses) = self.peers.get(client_id).cloned() else {
            return Ok(());
        };
        let mut failed = BTreeSet::new();
        let mut first_error: Option<anyhow::Error> = None;
        for address in addresses {
            if let Err(error) = self.release(address, client_id) {
                failed.insert(address);
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        if failed.is_empty() {
            self.peers.remove(client_id);
            Ok(())
        } else {
            self.peers.insert(client_id.to_string(), failed);
            Err(first_error.unwrap_or_else(|| anyhow!("部分对端虚拟地址路由未能删除")))
                .with_context(|| format!("移除对端 {client_id} 的虚拟地址路由失败"))
        }
    }

    pub(crate) async fn rollback_within(&mut self, total_timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + total_timeout;
        let mut failures = Vec::new();
        let addresses: Vec<IpAddr> = self.routes.keys().copied().collect();
        for address in addresses {
            if Instant::now() >= deadline {
                failures.push(format!("{}: 回滚超时", IpNet::from(address)));
                continue;
            }
            let Some(lease) = self.routes.remove(&address) else {
                continue;
            };
            if lease.owned {
                if let Err(error) = delete_route(&lease.route) {
                    failures.push(format!("{}: {error:#}", lease.route.describe()));
                    self.routes.insert(address, lease);
                }
            }
        }
        if failures.is_empty() {
            self.peers.clear();
            Ok(())
        } else {
            Err(anyhow!("回滚 Windows 对端虚拟地址路由失败: {}", failures.join("; ")))
        }
    }
}

fn peer_route_addresses(virtual_ips: &VirtualIps) -> BTreeSet<IpAddr> {
    let mut addresses = BTreeSet::new();
    if let Some(v4) = virtual_ips.ipv4 {
        if !v4.is_unspecified() {
            addresses.insert(IpAddr::V4(v4));
        }
    }
    if let Some(v6) = virtual_ips.ipv6 {
        if !v6.is_unspecified() {
            addresses.insert(IpAddr::V6(v6));
        }
    }
    addresses
}
