//! Windows policy routing for proxy modes.
//!
//! Windows has no policy-routing rules, so proxy modes are implemented with
//! longest-prefix matching on the main routing table:
//!
//! * physical bypass routes (more specific than the split defaults) keep LAN,
//!   direct CIDRs, virtual networks, control endpoints and peer endpoints on
//!   their physical path;
//! * `activate_global_proxy` installs two `/1` split-default routes on the TUN
//!   interface (plus proxy-CIDR overrides and, for an unverified IPv6 family, a
//!   fail-closed `/1` pair) so no traffic can leak to the physical default;
//! * the DoH DNS guard is attached while the global proxy is active.
//!
//! Every route this module adds carries metric 1 (TUN policy routes) or metric
//! 5 (physical bypass routes) so our proxy overrides win a same-prefix tie
//! against a bypass route.

use anyhow::{anyhow, bail, Context, Result};
use fuckipv6_common::{RoutingMode, VirtualIps};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::ffi::OsStrExt;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, CreateIpForwardEntry2,
    DeleteIpForwardEntry2, FreeMibTable, GetIpForwardTable2, IP_ADDRESS_PREFIX,
    MIB_IPFORWARD_ROW2,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0,
    MIB_IPPROTO_NETMGMT, NlroManual, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_IN6_0,
    SOCKADDR_INET,
};

use super::doh_dns::DohDnsGuard;
use super::recovery::RouteRecoverySnapshot;
use super::windows_route_probe::{probe_exit_path, ExitPathProbeReport, ProbeFamily};
use crate::network_setup::{ensure_stage, NetworkSetupStage};

/// Route metric for routes that steer traffic into the TUN interface.
pub(crate) const ROUTE_METRIC_TUN: u32 = 1;
/// Route metric for physical bypass routes (must lose ties against TUN routes).
pub(crate) const ROUTE_METRIC_BYPASS: u32 = 5;

const ROLLBACK_TIMEOUT: Duration = Duration::from_secs(4);
const HOST_NETWORK_RESTORE_ATTEMPTS: usize = 3;
const HOST_NETWORK_RESTORE_RETRY_DELAY: Duration = Duration::from_millis(50);
const EXIT_PATH_PROBE_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Family {
    V4,
    V6,
}

impl Family {
    fn af(self) -> ADDRESS_FAMILY {
        match self {
            Self::V4 => AF_INET,
            Self::V6 => AF_INET6,
        }
    }
}

pub(crate) fn family_of_address(address: &IpAddr) -> Family {
    match address {
        IpAddr::V4(_) => Family::V4,
        IpAddr::V6(_) => Family::V6,
    }
}

fn family_of_network(network: IpNet) -> Family {
    match network {
        IpNet::V4(_) => Family::V4,
        IpNet::V6(_) => Family::V6,
    }
}

/// One route added to the Windows routing table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WindowsRoute {
    pub(crate) destination: IpNet,
    pub(crate) next_hop: IpAddr,
    pub(crate) interface_luid: u64,
    pub(crate) interface_index: u32,
    pub(crate) metric: u32,
}

impl WindowsRoute {
    pub(crate) fn direct(
        destination: IpNet,
        interface_luid: u64,
        interface_index: u32,
        metric: u32,
    ) -> Self {
        let next_hop = match destination {
            IpNet::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpNet::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        Self {
            destination,
            next_hop,
            interface_luid,
            interface_index,
            metric,
        }
    }

    pub(crate) fn describe(&self) -> String {
        format!("{} metric {}", self.destination, self.metric)
    }

    fn row(&self) -> MIB_IPFORWARD_ROW2 {
        let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
        row.InterfaceLuid = NET_LUID_LH {
            Value: self.interface_luid,
        };
        row.InterfaceIndex = self.interface_index;
        row.DestinationPrefix = IP_ADDRESS_PREFIX {
            Prefix: ip_to_sockaddr(self.destination.network()),
            PrefixLength: self.destination.prefix_len(),
        };
        row.NextHop = ip_to_sockaddr(self.next_hop);
        row.SitePrefixLength = 0;
        row.ValidLifetime = u32::MAX;
        row.PreferredLifetime = u32::MAX;
        row.Metric = self.metric;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.Loopback = 0;
        row.AutoconfigureAddress = 0;
        row.Publish = 0;
        row.Immortal = 1;
        row.Age = 0;
        row.Origin = NlroManual;
        row
    }
}

/// A route row copied out of the system routing table.
#[derive(Debug, Clone)]
pub(crate) struct RouteTableEntry {
    pub(crate) destination: IpNet,
    pub(crate) next_hop: IpAddr,
    pub(crate) interface_luid: u64,
    pub(crate) interface_index: u32,
    pub(crate) metric: u32,
}

pub(crate) fn interface_luid_and_index(alias: &str) -> Result<(u64, u32)> {
    let wide: Vec<u16> = OsStr::new(alias).encode_wide().chain(Some(0)).collect();
    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    let result = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) };
    if result != NO_ERROR {
        bail!("无法解析 Windows 网络接口 {alias} (错误码: {result})");
    }
    let mut index = 0u32;
    let result = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) };
    if result != NO_ERROR || index == 0 {
        bail!("无法解析 Windows 网络接口索引 {alias} (错误码: {result})");
    }
    // SAFETY: ConvertInterfaceAliasToLuid initialized `luid` and returned NO_ERROR.
    Ok((unsafe { luid.Value }, index))
}

pub(crate) fn host_network(address: IpAddr) -> Result<IpNet> {
    match address {
        IpAddr::V4(address) => Ok(IpNet::V4(
            Ipv4Net::new(address, 32).context("创建 IPv4 主机路由失败")?,
        )),
        IpAddr::V6(address) => Ok(IpNet::V6(
            Ipv6Net::new(address, 128).context("创建 IPv6 主机路由失败")?,
        )),
    }
}

fn ip_to_sockaddr(address: IpAddr) -> SOCKADDR_INET {
    match address {
        IpAddr::V4(v4) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                sin_zero: [0; 8],
            },
        },
        IpAddr::V6(v6) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: v6.octets() },
                },
                Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
            },
        },
    }
}

fn sockaddr_to_ip(address: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: `si_family` selects the active union variant.
    unsafe {
        match address.si_family {
            AF_INET => {
                let bytes = address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
                Some(IpAddr::V4(Ipv4Addr::new(
                    bytes[0], bytes[1], bytes[2], bytes[3],
                )))
            }
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(
                address.Ipv6.sin6_addr.u.Byte,
            ))),
            _ => None,
        }
    }
}

fn sockaddr_to_network(address: &SOCKADDR_INET, prefix_len: u8) -> Option<IpNet> {
    let ip = sockaddr_to_ip(address)?;
    match ip {
        IpAddr::V4(v4) => Ipv4Net::new(v4, prefix_len).ok().map(IpNet::V4),
        IpAddr::V6(v6) => Ipv6Net::new(v6, prefix_len).ok().map(IpNet::V6),
    }
}

pub(crate) fn route_table_entries(family: Family) -> Result<Vec<RouteTableEntry>> {
    let mut table: *mut windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_TABLE2 =
        std::ptr::null_mut();
    let result = unsafe { GetIpForwardTable2(family.af(), &mut table) };
    if result != NO_ERROR {
        bail!(
            "枚举 Windows 路由表失败 (family {:?}, 错误码: {result})",
            family
        );
    }
    if table.is_null() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    // SAFETY: `table` was allocated by GetIpForwardTable2 and is freed below.
    unsafe {
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
        for row in rows {
            let destination =
                sockaddr_to_network(&row.DestinationPrefix.Prefix, row.DestinationPrefix.PrefixLength);
            let next_hop = sockaddr_to_ip(&row.NextHop);
            if let (Some(destination), Some(next_hop)) = (destination, next_hop) {
                entries.push(RouteTableEntry {
                    destination,
                    next_hop,
                    interface_luid: row.InterfaceLuid.Value,
                    interface_index: row.InterfaceIndex,
                    metric: row.Metric,
                });
            }
        }
        FreeMibTable(table as *const core::ffi::c_void);
    }
    Ok(entries)
}

/// Add a route. Returns `false` when an identical route already exists.
pub(crate) fn add_route(route: &WindowsRoute) -> Result<bool> {
    let row = route.row();
    let result = unsafe { CreateIpForwardEntry2(&row) };
    match result {
        NO_ERROR => Ok(true),
        ERROR_OBJECT_ALREADY_EXISTS => Ok(false),
        other => bail!("添加 Windows 路由 {} 失败 (错误码: {other})", route.describe()),
    }
}

/// Delete a route; a missing route is treated as already removed.
pub(crate) fn delete_route(route: &WindowsRoute) -> Result<()> {
    let row = route.row();
    let result = unsafe { DeleteIpForwardEntry2(&row) };
    match result {
        NO_ERROR | ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(()),
        other => bail!("删除 Windows 路由 {} 失败 (错误码: {other})", route.describe()),
    }
}

fn best_covering_route(rows: &[RouteTableEntry], address: IpAddr) -> Option<&RouteTableEntry> {
    rows.iter()
        .filter(|row| row.destination.contains(&address))
        .max_by(|left, right| {
            left.destination
                .prefix_len()
                .cmp(&right.destination.prefix_len())
                .then_with(|| right.metric.cmp(&left.metric))
        })
}

fn best_covering_non_tunnel_route(
    rows: &[RouteTableEntry],
    address: IpAddr,
    tun_luid: u64,
) -> Option<&RouteTableEntry> {
    rows.iter()
        .filter(|row| row.interface_luid != tun_luid && row.destination.contains(&address))
        .max_by(|left, right| {
            left.destination
                .prefix_len()
                .cmp(&right.destination.prefix_len())
                .then_with(|| right.metric.cmp(&left.metric))
        })
}

fn split_default_prefixes(family: Family) -> [IpNet; 2] {
    match family {
        Family::V4 => [
            IpNet::V4(Ipv4Net::new(Ipv4Addr::new(0, 0, 0, 0), 1).expect("valid split default")),
            IpNet::V4(Ipv4Net::new(Ipv4Addr::new(128, 0, 0, 0), 1).expect("valid split default")),
        ],
        Family::V6 => [
            IpNet::V6(Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 1).expect("valid split default")),
            IpNet::V6(Ipv6Net::new(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1).expect("valid split default")),
        ],
    }
}

fn is_split_default(destination: IpNet) -> bool {
    match destination {
        IpNet::V4(network) => {
            network.prefix_len() == 1
                && (network.network() == Ipv4Addr::new(0, 0, 0, 0)
                    || network.network() == Ipv4Addr::new(128, 0, 0, 0))
        }
        IpNet::V6(network) => {
            network.prefix_len() == 1
                && (network.network() == Ipv6Addr::UNSPECIFIED
                    || network.network() == Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0))
        }
    }
}

fn active_families(assigned_ips: &VirtualIps) -> HashSet<Family> {
    let mut families = HashSet::new();
    if assigned_ips.ipv4.is_some() {
        families.insert(Family::V4);
    }
    if assigned_ips.ipv6.is_some() {
        families.insert(Family::V6);
    }
    families
}

fn local_ipv4_networks() -> Vec<Ipv4Net> {
    [
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/4",
        "255.255.255.255/32",
    ]
    .into_iter()
    .filter_map(|network| network.parse().ok())
    .collect()
}

fn local_ipv6_networks() -> Vec<Ipv6Net> {
    ["::1/128", "2001:2::/48", "fc00::/7", "fe80::/10", "ff00::/8"]
        .into_iter()
        .filter_map(|network| network.parse().ok())
        .collect()
}

fn is_dynamic_bypass_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_multicast()
                && !address.is_broadcast()
        }
        IpAddr::V6(address) => {
            !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_multicast()
                && !address.is_unicast_link_local()
        }
    }
}

fn build_bypass_cidrs(
    mode: RoutingMode,
    assigned_ips: &VirtualIps,
    virtual_cidrs: &[IpNet],
    direct_cidrs: &[IpNet],
    control_endpoints: &[SocketAddr],
) -> Result<Vec<IpNet>> {
    if mode == RoutingMode::MeshOnly {
        return Ok(Vec::new());
    }
    let mut bypasses = BTreeSet::new();
    if assigned_ips.ipv4.is_some() {
        for network in local_ipv4_networks() {
            bypasses.insert(IpNet::V4(network));
        }
        for network in direct_cidrs.iter().filter(|network| matches!(network, IpNet::V4(_))) {
            bypasses.insert(*network);
        }
        for network in virtual_cidrs.iter().filter(|network| matches!(network, IpNet::V4(_))) {
            bypasses.insert(*network);
        }
    }
    if assigned_ips.ipv6.is_some() {
        for network in local_ipv6_networks() {
            bypasses.insert(IpNet::V6(network));
        }
        for network in direct_cidrs.iter().filter(|network| matches!(network, IpNet::V6(_))) {
            bypasses.insert(*network);
        }
        for network in virtual_cidrs.iter().filter(|network| matches!(network, IpNet::V6(_))) {
            bypasses.insert(*network);
        }
    }
    if mode == RoutingMode::BypassMainland {
        for network in fuckipv6_common::routing::mainland_china_cidrs() {
            let family = family_of_network(network);
            let assigned = match family {
                Family::V4 => assigned_ips.ipv4.is_some(),
                Family::V6 => assigned_ips.ipv6.is_some(),
            };
            if assigned {
                bypasses.insert(network);
            }
        }
    }
    for endpoint in control_endpoints {
        let address = endpoint.ip();
        if ((address.is_ipv4() && assigned_ips.ipv4.is_some())
            || (address.is_ipv6() && assigned_ips.ipv6.is_some()))
            && !address.is_unspecified()
            && !address.is_multicast()
        {
            bypasses.insert(host_network(address)?);
        }
    }
    Ok(bypasses.into_iter().collect())
}

#[derive(Debug, Clone)]
struct RoutePlan {
    mode: RoutingMode,
    tun_name: String,
    assigned_ips: VirtualIps,
    virtual_cidrs: Vec<IpNet>,
    direct_cidrs: Vec<IpNet>,
    proxy_cidrs: Vec<IpNet>,
    control_endpoints: Vec<SocketAddr>,
}

#[derive(Debug, Clone)]
struct PeerBypassRoute {
    route: WindowsRoute,
    references: usize,
}

pub(crate) struct WindowsRouteManager {
    tun_name: String,
    tun_luid: u64,
    tun_index: u32,
    active_families: HashSet<Family>,
    global_proxy_active: bool,
    static_bypass_routes: Vec<WindowsRoute>,
    proxy_override_routes: Vec<WindowsRoute>,
    split_default_routes: Vec<WindowsRoute>,
    peer_bypasses: HashMap<String, Vec<IpAddr>>,
    peer_bypass_routes: BTreeMap<IpAddr, PeerBypassRoute>,
    dns_guard: Option<DohDnsGuard>,
    plan: Option<RoutePlan>,
}

impl WindowsRouteManager {
    pub(crate) async fn install(
        mode: RoutingMode,
        tun_name: impl Into<String>,
        assigned_ips: &VirtualIps,
        virtual_cidrs: &[IpNet],
        direct_cidrs: &[IpNet],
        proxy_cidrs: &[IpNet],
        control_endpoints: &[SocketAddr],
    ) -> Result<Self> {
        let plan = RoutePlan {
            mode,
            tun_name: tun_name.into(),
            assigned_ips: assigned_ips.clone(),
            virtual_cidrs: virtual_cidrs.to_vec(),
            direct_cidrs: direct_cidrs.to_vec(),
            proxy_cidrs: proxy_cidrs.to_vec(),
            control_endpoints: control_endpoints.to_vec(),
        };
        Self::install_start(plan)
            .await
            .map_err(|error| ensure_stage(error, NetworkSetupStage::RouteSetup))
    }

    async fn install_start(plan: RoutePlan) -> Result<Self> {
        let (tun_luid, tun_index) = interface_luid_and_index(&plan.tun_name)
            .with_context(|| format!("无法解析 Windows TUN 接口 {}", plan.tun_name))?;
        let active = if plan.mode == RoutingMode::MeshOnly {
            HashSet::new()
        } else {
            active_families(&plan.assigned_ips)
        };
        let mut manager = Self {
            tun_name: plan.tun_name.clone(),
            tun_luid,
            tun_index,
            active_families: active,
            global_proxy_active: false,
            static_bypass_routes: Vec::new(),
            proxy_override_routes: Vec::new(),
            split_default_routes: Vec::new(),
            peer_bypasses: HashMap::new(),
            peer_bypass_routes: BTreeMap::new(),
            dns_guard: None,
            plan: Some(plan.clone()),
        };
        if manager.active_families.is_empty() {
            return Ok(manager);
        }
        let bypasses = build_bypass_cidrs(
            plan.mode,
            &plan.assigned_ips,
            &plan.virtual_cidrs,
            &plan.direct_cidrs,
            &plan.control_endpoints,
        )?;
        if let Err(error) = manager.prepare_bypass_routes(&bypasses) {
            let _ = manager.rollback().await;
            return Err(error).context("安装 Windows 代理旁路路由失败，已回滚");
        }
        tracing::info!(
            interface = %manager.tun_name,
            bypasses = manager.static_bypass_routes.len(),
            mode = ?plan.mode,
            "Windows 代理旁路路由已安装，等待 Exit 数据路径验证后再启用全局代理"
        );
        Ok(manager)
    }

    fn prepare_bypass_routes(&mut self, bypasses: &[IpNet]) -> Result<()> {
        self.remove_stale_split_defaults()?;
        let proxy_override_set: HashSet<IpNet> = self
            .plan
            .as_ref()
            .map(|plan| plan.proxy_cidrs.iter().copied().collect())
            .unwrap_or_default();
        let v4_rows = if self.family_active(Family::V4) {
            route_table_entries(Family::V4)?
                .into_iter()
                .filter(|row| row.interface_luid != self.tun_luid)
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let v6_rows = if self.family_active(Family::V6) {
            route_table_entries(Family::V6)?
                .into_iter()
                .filter(|row| row.interface_luid != self.tun_luid)
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let mut existing_v4: HashSet<IpNet> = v4_rows.iter().map(|row| row.destination).collect();
        let mut existing_v6: HashSet<IpNet> = v6_rows.iter().map(|row| row.destination).collect();

        for network in bypasses {
            if proxy_override_set.contains(network) {
                continue;
            }
            let family = family_of_network(*network);
            if !self.family_active(family) {
                continue;
            }
            let (rows, existing) = match family {
                Family::V4 => (&v4_rows, &mut existing_v4),
                Family::V6 => (&v6_rows, &mut existing_v6),
            };
            if existing.contains(network) {
                continue;
            }
            let Some(best) = best_covering_route(rows, network.network()) else {
                tracing::debug!(%network, "Windows 路由表中没有可用的物理路由，跳过该旁路网段");
                continue;
            };
            let route = WindowsRoute {
                destination: *network,
                next_hop: best.next_hop,
                interface_luid: best.interface_luid,
                interface_index: best.interface_index,
                metric: ROUTE_METRIC_BYPASS,
            };
            if add_route(&route)? {
                existing.insert(*network);
                self.static_bypass_routes.push(route);
            }
        }
        Ok(())
    }

    fn remove_stale_split_defaults(&self) -> Result<()> {
        let mut failures = Vec::new();
        for family in [Family::V4, Family::V6] {
            let rows = route_table_entries(family)?;
            for row in rows {
                if row.interface_luid != self.tun_luid || !is_split_default(row.destination) {
                    continue;
                }
                let route = WindowsRoute {
                    destination: row.destination,
                    next_hop: row.next_hop,
                    interface_luid: row.interface_luid,
                    interface_index: row.interface_index,
                    metric: row.metric,
                };
                if let Err(error) = delete_route(&route) {
                    failures.push(format!("{}: {error:#}", row.destination));
                }
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            bail!("清理上次遗留的 Windows 代理默认路由失败: {}", failures.join("; "))
        }
    }

    fn physical_bypass_route(&self, network: IpNet) -> Result<Option<WindowsRoute>> {
        let rows = route_table_entries(family_of_network(network))?;
        if rows.iter().any(|row| row.destination == network) {
            return Ok(None);
        }
        let Some(best) = best_covering_route(&rows, network.network()) else {
            tracing::debug!(%network, "Windows 路由表中没有可用的物理路由，跳过该旁路网段");
            return Ok(None);
        };
        let route = WindowsRoute {
            destination: network,
            next_hop: best.next_hop,
            interface_luid: best.interface_luid,
            interface_index: best.interface_index,
            metric: ROUTE_METRIC_BYPASS,
        };
        match add_route(&route)? {
            true => Ok(Some(route)),
            false => Ok(None),
        }
    }

    fn family_active(&self, family: Family) -> bool {
        self.active_families.contains(&family)
    }

    fn should_intercept_family(&self, family: Family, plan: &RoutePlan) -> bool {
        if self.active_families.contains(&family) {
            return true;
        }
        // Fail closed: an assigned IPv6 family that failed Exit validation must
        // still be steered into the TUN instead of the physical default route.
        family == Family::V6 && plan.assigned_ips.ipv6.is_some()
    }

    fn should_intercept_family_current(&self, family: Family) -> bool {
        if self.active_families.contains(&family) {
            return true;
        }
        self.plan
            .as_ref()
            .is_some_and(|plan| self.should_intercept_family(family, plan))
    }

    fn add_tun_policy_route(&self, destination: IpNet) -> Result<Option<WindowsRoute>> {
        let rows = route_table_entries(family_of_network(destination))?;
        if let Some(existing) = rows.iter().find(|row| row.destination == destination) {
            if existing.interface_luid == self.tun_luid {
                return Ok(None);
            }
            bail!(
                "Windows 代理路由 {} 已被其他接口占用，拒绝启用会泄漏流量的全局代理",
                destination
            );
        }
        let route = WindowsRoute::direct(destination, self.tun_luid, self.tun_index, ROUTE_METRIC_TUN);
        match add_route(&route)? {
            true => Ok(Some(route)),
            false => Ok(None),
        }
    }

    pub(crate) fn table_id(&self) -> u32 {
        self.tun_index
    }

    pub(crate) fn is_active(&self) -> bool {
        !self.active_families.is_empty()
    }

    pub(crate) fn global_proxy_active(&self) -> bool {
        self.global_proxy_active
    }

    pub(crate) fn has_dns_guard(&self) -> bool {
        self.dns_guard
            .as_ref()
            .is_some_and(|guard| !guard.uses_resolvectl())
    }

    pub(crate) async fn activate_global_proxy(&mut self) -> Result<()> {
        if self.global_proxy_active || !self.is_active() {
            return Ok(());
        }
        let plan = self
            .plan
            .clone()
            .context("Windows 路由管理器缺少原始路由策略，无法启用全局代理")?;

        let mut result: Result<()> = Ok(());
        for network in &plan.proxy_cidrs {
            if !self.family_active(family_of_network(*network)) {
                continue;
            }
            match self.add_tun_policy_route(*network) {
                Ok(Some(route)) => self.proxy_override_routes.push(route),
                Ok(None) => {}
                Err(error) => {
                    result = Err(error);
                    break;
                }
            }
        }
        if result.is_ok() {
            'families: for family in [Family::V4, Family::V6] {
                if !self.should_intercept_family(family, &plan) {
                    continue;
                }
                for destination in split_default_prefixes(family) {
                    match self.add_tun_policy_route(destination) {
                        Ok(Some(route)) => self.split_default_routes.push(route),
                        Ok(None) => {}
                        Err(error) => {
                            result = Err(error);
                            break 'families;
                        }
                    }
                }
            }
        }
        if let Err(error) = result {
            let _ = self.remove_policy_routes().await;
            return Err(error).context("启用 Windows 全局代理路由失败，已回滚");
        }

        match DohDnsGuard::install(&self.tun_name).await {
            Ok(guard) => self.dns_guard = Some(guard),
            Err(error) => {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "安装 Windows DoH DNS 代理失败，将继续使用系统 DNS"
                );
            }
        }
        self.global_proxy_active = true;
        tracing::info!(interface = %self.tun_name, "Windows 全局代理路由已启用");
        Ok(())
    }

    async fn remove_policy_routes(&mut self) -> Result<()> {
        let mut failures = Vec::new();
        remove_routes(&mut self.split_default_routes, &mut failures);
        remove_routes(&mut self.proxy_override_routes, &mut failures);
        self.global_proxy_active =
            !self.split_default_routes.is_empty() || !self.proxy_override_routes.is_empty();
        if failures.is_empty() {
            Ok(())
        } else {
            Err(anyhow!(
                "移除 Windows 全局代理路由失败: {}",
                failures.join("; ")
            ))
        }
    }

    pub(crate) async fn deactivate_global_proxy(&mut self) -> Result<()> {
        let mut last_error = None;
        for attempt in 0..HOST_NETWORK_RESTORE_ATTEMPTS {
            match self.deactivate_global_proxy_once().await {
                Ok(()) => return Ok(()),
                Err(error) => {
                    last_error = Some(error);
                    if attempt + 1 < HOST_NETWORK_RESTORE_ATTEMPTS {
                        sleep(HOST_NETWORK_RESTORE_RETRY_DELAY).await;
                    }
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow!("恢复 Windows 宿主网络失败")))
            .context("连续恢复 Windows 宿主网络失败")
    }

    async fn deactivate_global_proxy_once(&mut self) -> Result<()> {
        self.remove_policy_routes().await?;
        self.global_proxy_active = false;
        if let Some(guard) = self.dns_guard.as_mut() {
            guard
                .shutdown()
                .await
                .context("Windows 代理路由已移除，但恢复 DNS 配置失败")?;
            self.dns_guard = None;
        }
        Ok(())
    }

    pub(crate) async fn begin_exit_data_path_validation(
        &mut self,
        result_tx: mpsc::UnboundedSender<Result<ExitPathProbeReport>>,
    ) -> Result<()> {
        if !self.is_active() {
            bail!("Windows 路由管理器尚未准备代理路由");
        }
        if self.global_proxy_active {
            bail!("Windows 全局代理已启用，禁止重新运行 Exit 数据路径探针");
        }
        // Restore candidate families from the current route plan so migrating
        // from an IPv4-only Exit to a dual-stack Exit re-probes IPv6.
        if let Some(plan) = self.plan.as_ref() {
            if plan.mode != RoutingMode::MeshOnly {
                let candidate_families = active_families(&plan.assigned_ips);
                if !candidate_families.is_empty() {
                    self.active_families = candidate_families;
                }
            }
        }
        let families: Vec<ProbeFamily> = [Family::V4, Family::V6]
            .into_iter()
            .filter(|family| self.active_families.contains(family))
            .map(|family| match family {
                Family::V4 => ProbeFamily::V4,
                Family::V6 => ProbeFamily::V6,
            })
            .collect();
        if families.is_empty() {
            bail!("当前没有可验证的地址族");
        }
        let tun_luid = self.tun_luid;
        let tun_index = self.tun_index;
        tokio::spawn(async move {
            let result = timeout(
                EXIT_PATH_PROBE_TIMEOUT,
                probe_exit_path(&families, tun_luid, tun_index),
            )
            .await
            .map_err(|_| anyhow!("Exit 数据路径探针超过 {:?}", EXIT_PATH_PROBE_TIMEOUT))
            .and_then(|result| result);
            let _ = result_tx.send(result);
        });
        Ok(())
    }

    pub(crate) async fn complete_exit_data_path_validation(
        &mut self,
        probe_result: Result<ExitPathProbeReport>,
    ) -> Result<()> {
        let report = probe_result.context("Windows Exit 数据路径探针失败")?;
        if !report.has_usable_family() {
            bail!("Exit 数据路径探针未验证任何可用地址族");
        }
        self.active_families.retain(|family| match family {
            Family::V4 => report.ipv4,
            Family::V6 => report.ipv6,
        });
        tracing::info!(ipv4 = report.ipv4, ipv6 = report.ipv6, "Windows Exit 数据路径探针完成");
        Ok(())
    }

    pub(crate) async fn reconfigure(
        &mut self,
        mode: RoutingMode,
        tun_name: impl Into<String>,
        assigned_ips: &VirtualIps,
        virtual_cidrs: &[IpNet],
        direct_cidrs: &[IpNet],
        proxy_cidrs: &[IpNet],
        control_endpoints: &[SocketAddr],
    ) -> Result<()> {
        let previous_plan = self
            .plan
            .clone()
            .context("当前 Windows 路由管理器缺少原始路由策略，无法重新配置")?;
        let peer_bypasses: Vec<(String, Vec<IpAddr>)> = self
            .peer_bypasses
            .iter()
            .map(|(client_id, addresses)| (client_id.clone(), addresses.clone()))
            .collect();
        let was_global_proxy_active = self.global_proxy_active;
        let previous_active_families = self.active_families.clone();
        self.rollback_checked()
            .await
            .context("重新配置 Windows 策略路由前回滚旧路由失败")?;

        let new_plan = RoutePlan {
            mode,
            tun_name: tun_name.into(),
            assigned_ips: assigned_ips.clone(),
            virtual_cidrs: virtual_cidrs.to_vec(),
            direct_cidrs: direct_cidrs.to_vec(),
            proxy_cidrs: proxy_cidrs.to_vec(),
            control_endpoints: control_endpoints.to_vec(),
        };
        let preserved_active_families =
            was_global_proxy_active.then_some(&previous_active_families);
        match Self::install_plan_with_peers(
            new_plan,
            &peer_bypasses,
            was_global_proxy_active,
            preserved_active_families,
        )
        .await
        {
            Ok(new_manager) => {
                *self = new_manager;
                Ok(())
            }
            Err(error) => {
                match Self::install_plan_with_peers(
                    previous_plan,
                    &peer_bypasses,
                    was_global_proxy_active,
                    preserved_active_families,
                )
                .await
                {
                    Ok(old_manager) => {
                        *self = old_manager;
                        Err(error).context("重新配置 Windows 策略路由失败，已恢复原有策略")
                    }
                    Err(restore_error) => Err(anyhow!(
                        "重新配置 Windows 策略路由失败: {error:#}; 恢复原有策略也失败: {restore_error:#}"
                    )),
                }
            }
        }
    }

    async fn install_plan_with_peers(
        plan: RoutePlan,
        peer_bypasses: &[(String, Vec<IpAddr>)],
        activate_global_proxy: bool,
        preserved_active_families: Option<&HashSet<Family>>,
    ) -> Result<Self> {
        let mut manager = Self::install_start(plan).await?;
        if let Some(preserved) = preserved_active_families {
            let intersection: HashSet<Family> = manager
                .active_families
                .intersection(preserved)
                .copied()
                .collect();
            if !intersection.is_empty() {
                manager.active_families = intersection;
            }
        }
        for (client_id, addresses) in peer_bypasses {
            if let Err(error) = manager.add_peer_bypass_addresses(client_id, addresses).await {
                let rollback_error = manager.rollback_checked().await.err();
                return match rollback_error {
                    Some(rollback_error) => Err(anyhow!(
                        "恢复对端旁路失败: {error:#}; 回滚新策略也失败: {rollback_error:#}"
                    )),
                    None => Err(error).context("恢复对端旁路失败，新策略已回滚"),
                };
            }
        }
        if activate_global_proxy {
            if let Err(error) = manager.activate_global_proxy().await {
                let rollback_error = manager.rollback_checked().await.err();
                return match rollback_error {
                    Some(rollback_error) => Err(anyhow!(
                        "重新启用全局代理失败: {error:#}; 回滚新策略也失败: {rollback_error:#}"
                    )),
                    None => Err(error).context("重新启用全局代理失败，新策略已回滚"),
                };
            }
        }
        Ok(manager)
    }

    pub(crate) async fn refresh_plan(&mut self) -> Result<()> {
        let plan = self
            .plan
            .clone()
            .context("当前 Windows 路由管理器缺少原始路由策略，无法刷新")?;
        let tun_name = plan.tun_name.clone();
        self.reconfigure(
            plan.mode,
            tun_name,
            &plan.assigned_ips,
            &plan.virtual_cidrs,
            &plan.direct_cidrs,
            &plan.proxy_cidrs,
            &plan.control_endpoints,
        )
        .await
    }

    pub(crate) async fn add_peer_bypasses(
        &mut self,
        client_id: &str,
        endpoints: &[SocketAddr],
    ) -> Result<()> {
        if !self.is_active() {
            return Ok(());
        }
        let addresses: Vec<IpAddr> = endpoints
            .iter()
            .map(|endpoint| endpoint.ip())
            .filter(|address| is_dynamic_bypass_address(*address))
            .collect();
        self.add_peer_bypass_addresses(client_id, &addresses).await
    }

    async fn add_peer_bypass_addresses(
        &mut self,
        client_id: &str,
        addresses: &[IpAddr],
    ) -> Result<()> {
        if !self.is_active() {
            return Ok(());
        }
        let mut next_addresses = addresses.to_vec();
        next_addresses.sort_unstable();
        next_addresses.dedup();
        next_addresses.retain(|address| self.should_intercept_family_current(family_of_address(address)));

        let previous_addresses = self
            .peer_bypasses
            .get(client_id)
            .cloned()
            .unwrap_or_default();
        if previous_addresses == next_addresses {
            return Ok(());
        }
        let prev_set: std::collections::HashSet<IpAddr> =
            previous_addresses.iter().copied().collect();
        let next_set: std::collections::HashSet<IpAddr> =
            next_addresses.iter().copied().collect();

        // Differential add-before-remove update so active relay/peer flows do
        // not experience a loopback window when sibling peers change.
        let mut acquired: Vec<(IpAddr, bool)> = Vec::new();
        let mut failure: Option<anyhow::Error> = None;
        for address in &next_addresses {
            if prev_set.contains(address) {
                continue;
            }
            if self.peer_bypass_routes.contains_key(address) {
                let entry = self
                    .peer_bypass_routes
                    .get_mut(address)
                    .expect("checked above");
                entry.references += 1;
                acquired.push((*address, false));
                continue;
            }
            match self.peer_bypass_route_for(*address) {
                Ok(Some(route)) => {
                    self.peer_bypass_routes.insert(
                        *address,
                        PeerBypassRoute {
                            route,
                            references: 1,
                        },
                    );
                    acquired.push((*address, true));
                }
                Ok(None) => {}
                Err(error) => {
                    failure = Some(error);
                    break;
                }
            }
        }
        if let Some(error) = failure {
            for (address, created) in acquired.into_iter().rev() {
                if created {
                    if let Some(entry) = self.peer_bypass_routes.remove(&address) {
                        if let Err(delete_error) = delete_route(&entry.route) {
                            tracing::warn!(%address, error = %format!("{delete_error:#}"), "回滚对端旁路路由失败");
                        }
                    }
                } else if let Some(entry) = self.peer_bypass_routes.get_mut(&address) {
                    entry.references = entry.references.saturating_sub(1);
                }
            }
            return Err(error)
                .with_context(|| format!("无法为对端 {client_id} 安装物理网络旁路路由"));
        }
        if next_addresses.is_empty() {
            self.peer_bypasses.remove(client_id);
        } else {
            self.peer_bypasses
                .insert(client_id.to_string(), next_addresses);
        }

        for address in previous_addresses {
            if next_set.contains(&address) {
                continue;
            }
            let remove_route = if let Some(entry) = self.peer_bypass_routes.get_mut(&address) {
                entry.references = entry.references.saturating_sub(1);
                entry.references == 0
            } else {
                false
            };
            if remove_route {
                if let Some(entry) = self.peer_bypass_routes.remove(&address) {
                    if let Err(error) = delete_route(&entry.route) {
                        tracing::warn!(%address, error = %format!("{error:#}"), "删除过期的 Windows 对端旁路路由失败，保留所有权以待后续回滚");
                        self.peer_bypass_routes.insert(address, entry);
                    }
                }
            }
        }
        Ok(())
    }

    fn peer_bypass_route_for(&self, address: IpAddr) -> Result<Option<WindowsRoute>> {
        let family = family_of_address(&address);
        let destination = host_network(address)?;
        let rows = route_table_entries(family)?;
        if rows
            .iter()
            .any(|row| row.destination == destination && row.interface_luid != self.tun_luid)
        {
            return Ok(None);
        }
        let Some(best) = best_covering_non_tunnel_route(&rows, address, self.tun_luid) else {
            tracing::debug!(%address, "Windows 没有可用的物理路由，无法安装对端旁路");
            return Ok(None);
        };
        let route = WindowsRoute {
            destination,
            next_hop: best.next_hop,
            interface_luid: best.interface_luid,
            interface_index: best.interface_index,
            metric: ROUTE_METRIC_BYPASS,
        };
        match add_route(&route)? {
            true => Ok(Some(route)),
            false => Ok(None),
        }
    }

    pub(crate) async fn remove_peer_bypasses(&mut self, client_id: &str) -> Result<()> {
        let Some(addresses) = self.peer_bypasses.remove(client_id) else {
            return Ok(());
        };
        let mut first_error: Option<anyhow::Error> = None;
        let mut failed_addresses = Vec::new();
        for address in addresses {
            let Some(entry) = self.peer_bypass_routes.get_mut(&address) else {
                continue;
            };
            if entry.references > 1 {
                entry.references -= 1;
                continue;
            }
            let entry = self.peer_bypass_routes.remove(&address).expect("checked above");
            if let Err(error) = delete_route(&entry.route) {
                tracing::warn!(%address, error = %format!("{error:#}"), "删除对端旁路路由失败");
                self.peer_bypass_routes.insert(address, entry);
                failed_addresses.push(address);
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        if failed_addresses.is_empty() {
            Ok(())
        } else {
            self.peer_bypasses
                .insert(client_id.to_string(), failed_addresses);
            Err(first_error.unwrap_or_else(|| anyhow!("部分对端旁路路由未能删除")))
                .context("部分对端物理网络旁路路由未能删除")
        }
    }

    pub(crate) async fn rollback(&mut self) -> Result<()> {
        self.rollback_within(ROLLBACK_TIMEOUT).await
    }

    async fn rollback_checked(&mut self) -> Result<()> {
        self.rollback_within(ROLLBACK_TIMEOUT).await
    }

    pub(crate) async fn rollback_within(&mut self, total_timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + total_timeout;
        let mut failures = Vec::new();
        remove_routes(&mut self.split_default_routes, &mut failures);
        remove_routes(&mut self.proxy_override_routes, &mut failures);

        let addresses: Vec<IpAddr> = self.peer_bypass_routes.keys().copied().collect();
        for address in addresses {
            if Instant::now() >= deadline {
                failures.push(format!("{}: 回滚超时", IpNet::from(address)));
                continue;
            }
            let Some(entry) = self.peer_bypass_routes.remove(&address) else {
                continue;
            };
            if let Err(error) = delete_route(&entry.route) {
                failures.push(format!("{}: {error:#}", entry.route.describe()));
                self.peer_bypass_routes.insert(address, entry);
            }
        }
        remove_routes(&mut self.static_bypass_routes, &mut failures);

        if let Some(guard) = self.dns_guard.as_mut() {
            if let Err(error) = guard.shutdown().await {
                failures.push(format!("恢复 Windows DoH DNS 配置失败: {error:#}"));
            } else {
                self.dns_guard = None;
            }
        }

        self.global_proxy_active =
            !self.split_default_routes.is_empty() || !self.proxy_override_routes.is_empty();
        if failures.is_empty() {
            self.peer_bypasses.clear();
            self.peer_bypass_routes.clear();
            self.static_bypass_routes.clear();
            self.plan = None;
            Ok(())
        } else {
            Err(anyhow!("回滚 Windows 策略路由失败: {}", failures.join("; ")))
        }
    }

    pub(crate) async fn recovery_snapshot(&self) -> Result<RouteRecoverySnapshot> {
        let mut snapshot = RouteRecoverySnapshot {
            expected_routes: 0,
            installed_routes: 0,
            missing_routes: 0,
            duplicate_routes: 0,
            residual_routes: 0,
            stale_interface_routes: 0,
        };
        let assigned_ipv6 = self
            .plan
            .as_ref()
            .is_some_and(|plan| plan.assigned_ips.ipv6.is_some());
        for family in [Family::V4, Family::V6] {
            let rows = route_table_entries(family)?;
            let tun_rows: Vec<&RouteTableEntry> = rows
                .iter()
                .filter(|row| row.interface_luid == self.tun_luid)
                .collect();
            if !self.global_proxy_active {
                let leftover = tun_rows
                    .iter()
                    .filter(|row| is_split_default(row.destination))
                    .count();
                snapshot.residual_routes = snapshot.residual_routes.saturating_add(leftover);
                continue;
            }
            let active = self.active_families.contains(&family);
            let fail_closed = family == Family::V6 && !active && assigned_ipv6;
            if !active && !fail_closed {
                continue;
            }
            snapshot.expected_routes = snapshot.expected_routes.saturating_add(2);
            for prefix in split_default_prefixes(family) {
                let matching: Vec<&&RouteTableEntry> = tun_rows
                    .iter()
                    .filter(|row| row.destination == prefix)
                    .collect();
                if matching.is_empty() {
                    snapshot.missing_routes = snapshot.missing_routes.saturating_add(1);
                } else {
                    snapshot.installed_routes = snapshot.installed_routes.saturating_add(1);
                    snapshot.duplicate_routes = snapshot
                        .duplicate_routes
                        .saturating_add(matching.len().saturating_sub(1));
                }
            }
        }
        Ok(snapshot)
    }
}

impl Drop for WindowsRouteManager {
    fn drop(&mut self) {
        for route in self
            .split_default_routes
            .iter()
            .chain(self.proxy_override_routes.iter())
            .chain(self.static_bypass_routes.iter())
        {
            if let Err(error) = delete_route(route) {
                tracing::warn!(error = %format!("{error:#}"), route = %route.describe(), "Drop 清理 Windows 路由失败");
            }
        }
        for entry in self.peer_bypass_routes.values() {
            if let Err(error) = delete_route(&entry.route) {
                tracing::warn!(error = %format!("{error:#}"), route = %entry.route.describe(), "Drop 清理 Windows 对端旁路路由失败");
            }
        }
    }
}

fn remove_routes(routes: &mut Vec<WindowsRoute>, failures: &mut Vec<String>) {
    let mut retained = Vec::new();
    for route in routes.drain(..) {
        if let Err(error) = delete_route(&route) {
            failures.push(format!("{}: {error:#}", route.describe()));
            retained.push(route);
        }
    }
    *routes = retained;
}
