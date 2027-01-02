use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

/// 路由分流动作
#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub enum RoutingAction {
    /// 直连（走本地物理网卡默认网关）
    Direct,
    /// 代理（走指定的 Exit Node 出口网关）
    Proxy,
    /// 虚拟局域网（走 P2P / 中继对等网络）
    Mesh,
    /// 阻断（丢弃数据包）
    Reject,
}

/// 客户端智能分流模式
#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize, Default)]
pub enum RoutingMode {
    /// 仅虚拟局域网（默认模式，不接管公网出口）
    #[default]
    MeshOnly,
    /// 绕过中国大陆（大陆 IP 直连，其余境外与非局域网流量走 Exit Node）
    BypassMainland,
    /// 全局代理（除本地局域网与虚拟网外，所有公网流量均走 Exit Node）
    GlobalProxy,
}

/// Exact host records served on this network, and optional systemd-resolved
/// route-only domains for a member consuming another node's records.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct MeshDns {
    pub records: Vec<MeshDnsRecord>,
    pub tls_routes: Vec<MeshTlsRoute>,
    pub tls_port: Option<u16>,
    pub resolver: Option<IpAddr>,
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshDnsRecord {
    pub name: String,
    pub address: IpAddr,
}

/// Pass through TLS to a local HTTPS service chosen by ClientHello SNI.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshTlsRoute {
    pub name: String,
    pub local_port: u16,
}

impl MeshDns {
    pub fn disabled(&self) -> bool {
        self.records.is_empty()
            && self.resolver.is_none()
            && self.domains.is_empty()
            && self.tls_routes.is_empty()
            && self.tls_port.is_none()
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        use anyhow::ensure;
        ensure!(
            self.disabled() || cfg!(target_os = "linux"),
            "mesh DNS requires Linux"
        );
        ensure!(
            self.records.len() <= 128 && self.domains.len() <= 32,
            "too many mesh DNS entries"
        );
        ensure!(
            self.resolver.is_some() != self.domains.is_empty(),
            "configure both a resolver and split DNS domains"
        );
        ensure!(
            self.tls_routes.len() <= 32 && self.tls_port.is_some() != self.tls_routes.is_empty(),
            "set a TLS listen port and at least one TLS route together"
        );
        if let Some(port) = self.tls_port {
            ensure!(port != 0 && port != 53, "invalid TLS listen port");
        }
        let mut hosts = std::collections::HashSet::new();
        for route in &self.tls_routes {
            ensure!(
                route.local_port != 0 && hosts.insert(route.name.to_ascii_lowercase()),
                "invalid or duplicate TLS route"
            );
        }
        for name in self
            .domains
            .iter()
            .chain(self.records.iter().map(|r| &r.name))
            .chain(self.tls_routes.iter().map(|r| &r.name))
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
        for address in self.records.iter().map(|r| r.address).chain(self.resolver) {
            ensure!(
                !address.is_unspecified() && !address.is_multicast() && !address.is_loopback(),
                "expected a unicast network address"
            );
        }
        let mut seen = std::collections::HashSet::new();
        for record in &self.records {
            ensure!(
                seen.insert((record.name.to_ascii_lowercase(), record.address.is_ipv4())),
                "only one address per family and name is supported"
            );
        }
        Ok(())
    }
}

/// 智能分流与出口网关客户端配置
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize, Default)]
pub struct RoutingConfig {
    #[serde(default, skip_serializing_if = "MeshDns::disabled")]
    pub mesh_dns: MeshDns,
    /// 路由分流模式 (MeshOnly, BypassMainland, GlobalProxy)
    #[serde(default)]
    pub mode: RoutingMode,

    /// 指定使用的出口节点（支持虚拟 IPv6、虚拟 IPv4 或 ClientId）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_node: Option<String>,

    /// 自定义直连 CIDR 列表
    #[serde(default)]
    pub direct_cidrs: Vec<String>,

    /// 自定义代理 CIDR 列表
    #[serde(default)]
    pub proxy_cidrs: Vec<String>,
}

/// 出口网关（Exit Node）声明配置
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize, Default)]
pub struct ExitNodeConfig {
    /// 是否开启作为出口网关
    pub enabled: bool,
    /// 允许访问出口的客户端公钥指纹白名单（为空则允许所有同网节点）
    #[serde(default)]
    pub allowed_clients: Vec<String>,
    /// 是否允许访问出口所在节点的局域网设备 (如 192.168.1.0/24)
    #[serde(default)]
    pub allow_lan_access: bool,
    /// 出口节点地理位置标识（如 "HK", "US", "JP" 等，可选）
    #[serde(default)]
    pub region: Option<String>,
}

/// Stable schema version for Exit Node capability data exposed to every UI/API
/// adapter.
pub const EXIT_NODE_CAPABILITY_SCHEMA_VERSION: u16 = 1;

/// Host platforms with distinct Exit Node implementation requirements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitNodePlatform {
    Linux,
    Windows,
    Macos,
    Other,
}

impl ExitNodePlatform {
    pub const fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(target_os = "macos")]
        {
            Self::Macos
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            Self::Other
        }
    }

    pub const fn supports_exit_node(self) -> bool {
        matches!(self, Self::Linux | Self::Windows | Self::Macos)
    }
}

impl Default for ExitNodePlatform {
    fn default() -> Self {
        Self::current()
    }
}

/// Machine-readable reasons that make an Exit Node action unavailable.
///
/// Adapters must render these reasons instead of treating an enabled config
/// flag as proof that kernel forwarding and NAT were installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitNodeUnsupportedReason {
    PlatformNotLinux,
    PrivilegesRequired,
    RoutingToolUnavailable,
    IptablesUnavailable,
    Ipv4ForwardingUnavailable,
}

impl ExitNodeUnsupportedReason {
    pub const fn message(self) -> &'static str {
        match self {
            Self::PlatformNotLinux => "Exit Node is not supported on this platform",
            Self::PrivilegesRequired => "root privileges are required",
            Self::RoutingToolUnavailable => "the ip routing tool is unavailable",
            Self::IptablesUnavailable => "the iptables tool is unavailable",
            Self::Ipv4ForwardingUnavailable => "the IPv4 forwarding sysctl is unavailable",
        }
    }
}

impl fmt::Display for ExitNodeUnsupportedReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message())
    }
}

/// Current, non-secret Exit Node capability truth for one node process.
///
/// `supported` is authoritative: it reports whether the L4 Exit proxy data
/// plane can run on this platform. The forwarding/NAT/cleanup fields describe
/// the legacy kernel data plane retained for wire compatibility. The L4 proxy
/// installs no kernel forwarding or NAT rules; on Windows it adds only narrow
/// inbound firewall rules for its listener. The forwarding, NAT and cleanup
/// fields therefore remain false on Windows, macOS and unsupported platforms.
/// On Linux they are informational: systems without iptables (for example
/// nftables-only OpenWrt) still support Exit through the L4 proxy.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct ExitNodeCapabilities {
    pub schema_version: u16,
    pub platform: ExitNodePlatform,
    pub supported: bool,
    pub ipv4_forwarding: bool,
    pub ipv6_forwarding: bool,
    pub nat: bool,
    pub cleanup: bool,
    pub unsupported_reasons: Vec<ExitNodeUnsupportedReason>,
}

impl ExitNodeCapabilities {
    /// Probe the current host. Linux inspects its host prerequisites;
    /// Windows and macOS use the L4 proxy without host forwarding rules.
    pub fn detect() -> Self {
        Self::for_platform(ExitNodePlatform::current())
    }

    /// Probe capabilities for a platform. This is public so adapters can make
    /// fail-closed decisions from the same contract.
    pub fn for_platform(platform: ExitNodePlatform) -> Self {
        if matches!(
            platform,
            ExitNodePlatform::Windows | ExitNodePlatform::Macos
        ) {
            return Self {
                schema_version: EXIT_NODE_CAPABILITY_SCHEMA_VERSION,
                platform,
                supported: true,
                ipv4_forwarding: false,
                ipv6_forwarding: false,
                nat: false,
                cleanup: false,
                unsupported_reasons: Vec::new(),
            };
        }
        if !platform.supports_exit_node() {
            return Self {
                schema_version: EXIT_NODE_CAPABILITY_SCHEMA_VERSION,
                platform,
                supported: false,
                ipv4_forwarding: false,
                ipv6_forwarding: false,
                nat: false,
                cleanup: false,
                unsupported_reasons: vec![ExitNodeUnsupportedReason::PlatformNotLinux],
            };
        }

        detect_linux_exit_node_capabilities()
    }

    /// Human-readable explanation suitable for a UI/API error message.
    pub fn unsupported_explanation(&self) -> String {
        if self.unsupported_reasons.is_empty() {
            return "Exit Node is supported".to_string();
        }
        self.unsupported_reasons
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ")
    }
}

impl Default for ExitNodeCapabilities {
    fn default() -> Self {
        Self::detect()
    }
}

/// Typed error used when a configuration or command attempts to enable Exit
/// Node on a platform where it cannot work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitNodeUnsupportedError {
    pub platform: ExitNodePlatform,
    pub reason: ExitNodeUnsupportedReason,
}

impl ExitNodeUnsupportedError {
    const fn unsupported_platform(platform: ExitNodePlatform) -> Self {
        Self {
            platform,
            reason: ExitNodeUnsupportedReason::PlatformNotLinux,
        }
    }
}

impl fmt::Display for ExitNodeUnsupportedError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Exit Node is unsupported on {:?}: {}",
            self.platform, self.reason
        )
    }
}

impl std::error::Error for ExitNodeUnsupportedError {}

/// Fail closed unless the target platform has an Exit Node data-plane design.
pub fn ensure_exit_node_platform_supported(
    platform: ExitNodePlatform,
) -> Result<(), ExitNodeUnsupportedError> {
    if platform.supports_exit_node() {
        Ok(())
    } else {
        Err(ExitNodeUnsupportedError::unsupported_platform(platform))
    }
}

fn detect_linux_exit_node_capabilities() -> ExitNodeCapabilities {
    let privileged = effective_linux_uid() == Some(0);
    let ip_available = executable_available("ip");
    let iptables_available = executable_available("iptables");
    let ip6tables_available = executable_available("ip6tables");
    let ipv4_forwarding =
        privileged && std::path::Path::new("/proc/sys/net/ipv4/ip_forward").is_file();
    let ipv6_forwarding = privileged
        && ip6tables_available
        && std::path::Path::new("/proc/sys/net/ipv6/conf/all/forwarding").is_file();
    let nat = privileged && iptables_available;
    let cleanup = privileged && ip_available && iptables_available;

    let mut unsupported_reasons = Vec::new();
    if !privileged {
        unsupported_reasons.push(ExitNodeUnsupportedReason::PrivilegesRequired);
    }
    if !ip_available {
        unsupported_reasons.push(ExitNodeUnsupportedReason::RoutingToolUnavailable);
    }

    ExitNodeCapabilities {
        schema_version: EXIT_NODE_CAPABILITY_SCHEMA_VERSION,
        platform: ExitNodePlatform::Linux,
        supported: unsupported_reasons.is_empty(),
        ipv4_forwarding,
        ipv6_forwarding,
        nat,
        cleanup,
        unsupported_reasons,
    }
}

fn effective_linux_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_effective_uid(&status)
}

fn parse_effective_uid(status: &str) -> Option<u32> {
    status.lines().find_map(|line| {
        let mut fields = line.strip_prefix("Uid:")?.split_whitespace();
        fields.nth(1)?.parse().ok()
    })
}

fn executable_available(name: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|directory| {
        let candidate = directory.join(name);
        if !candidate.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            candidate
                .metadata()
                .map(|metadata| metadata.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        }
        #[cfg(not(unix))]
        {
            true
        }
    })
}

/// 判断 IP 是否为私有、链路本地或回环地址
pub fn is_private_or_local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || (octets[0] == 100 && (octets[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
                || (octets[0] == 198 && (octets[1] & 0xfe) == 18) // 198.18.0.0/15 benchmark
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || ((segs[0] & 0xfe00) == 0xfc00) // Unique Local (fc00::/7)
                || ((segs[0] & 0xffc0) == 0xfe80) // Link-Local (fe80::/10)
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0) // 64:ff9b::/96 NAT64
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001) // 64:ff9b:1::/48 local NAT64
                || v6.is_multicast()
        }
    }
}

/// 核心大段中国大陆常用 IPv6 前缀基数表
static CN_IPV6_PREFIXES: &[(u128, u8)] = &[
    (0x2408_0000_0000_0000_0000_0000_0000_0000, 16), // 2408::/16 (中国联通)
    (0x2409_0000_0000_0000_0000_0000_0000_0000, 16), // 2409::/16 (中国移动)
    (0x240e_0000_0000_0000_0000_0000_0000_0000, 16), // 240e::/16 (中国电信)
    (0x240a_0000_0000_0000_0000_0000_0000_0000, 16), // 240a::/16 (CSTNET/CNNIC)
    (0x2001_0250_0000_0000_0000_0000_0000_0000, 32), // 2001:250::/32 (CERNET 教育网)
    (0x2400_3200_0000_0000_0000_0000_0000_0000, 32), // 2400:3200::/32 (阿里云 DNS)
    (0x2402_4e00_0000_0000_0000_0000_0000_0000, 32), // 2402:4e00::/32 (腾讯云 DNS)
];

/// 返回内置的中国大陆 IPv4/IPv6 直连网段。
///
/// IPv4 使用内置 RIR GeoIP 数据库（`CN` 全量精确合并网段），与 [`is_mainland_china_ip`]
/// 严格一致；避免粗粒度 `/8` 误伤香港/新加坡/日本等海外节点。
pub fn mainland_china_cidrs() -> Vec<IpNet> {
    let v4_cidrs = crate::geoip::mainland_china_ipv4_cidrs();
    let mut networks = Vec::with_capacity(v4_cidrs.len() + CN_IPV6_PREFIXES.len());

    for network in v4_cidrs {
        networks.push(IpNet::V4(network));
    }
    for &(prefix, prefix_len) in CN_IPV6_PREFIXES {
        if let Ok(network) = Ipv6Net::new(Ipv6Addr::from(prefix), prefix_len) {
            networks.push(IpNet::V6(network));
        }
    }

    networks
}

/// 判断指定 IP 是否属于中国大陆 IP 地址段
pub fn is_mainland_china_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if is_private_or_local(IpAddr::V4(v4)) {
                return false;
            }
            crate::geoip::is_mainland_china_ipv4(v4)
        }
        IpAddr::V6(v6) => {
            if is_private_or_local(IpAddr::V6(v6)) {
                return false;
            }
            let ip_u128 = u128::from(v6);
            for &(prefix, mask_len) in CN_IPV6_PREFIXES {
                let mask = if mask_len == 0 {
                    0
                } else {
                    !((1u128 << (128 - mask_len)) - 1)
                };
                if (ip_u128 & mask) == (prefix & mask) {
                    return true;
                }
            }
            false
        }
    }
}

/// 智能分流路由规则判定引擎
#[derive(Debug, Clone)]
pub struct SmartRouteEngine {
    mode: RoutingMode,
    virtual_network_v6: Option<Ipv6Net>,
    virtual_network_v4: Option<Ipv4Net>,
    custom_direct_cidrs: Vec<IpNet>,
    custom_proxy_cidrs: Vec<IpNet>,
}

impl SmartRouteEngine {
    /// 创建分流判定引擎
    pub fn new(mode: RoutingMode) -> Self {
        Self {
            mode,
            virtual_network_v6: "fd00::/64".parse().ok(),
            virtual_network_v4: "10.8.0.0/24".parse().ok(),
            custom_direct_cidrs: Vec::new(),
            custom_proxy_cidrs: Vec::new(),
        }
    }

    /// 获取当前路由分流模式
    pub fn routing_mode(&self) -> RoutingMode {
        self.mode
    }

    /// 热更新分流模式，不影响已配置的自定义 CIDR 与虚拟网络前缀。
    pub fn set_routing_mode(&mut self, mode: RoutingMode) {
        self.mode = mode;
    }

    /// 判断地址是否属于虚拟内网，而不是物理局域网或公网。
    pub fn is_virtual_network(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self
                .virtual_network_v4
                .as_ref()
                .is_some_and(|network| network.contains(&v4)),
            IpAddr::V6(v6) => self
                .virtual_network_v6
                .as_ref()
                .is_some_and(|network| network.contains(&v6)),
        }
    }

    /// 设置虚拟网络前缀（用于准确判定 Mesh 流量）
    pub fn set_virtual_networks(&mut self, v6: Option<Ipv6Net>, v4: Option<Ipv4Net>) {
        self.virtual_network_v6 = v6;
        self.virtual_network_v4 = v4;
    }

    /// 添加自定义直连 CIDR
    pub fn add_direct_cidr(&mut self, cidr: IpNet) {
        self.custom_direct_cidrs.push(cidr);
    }

    /// 添加自定义代理 CIDR
    pub fn add_proxy_cidr(&mut self, cidr: IpNet) {
        self.custom_proxy_cidrs.push(cidr);
    }

    /// 热更新自定义直连与代理 CIDR 列表
    pub fn set_custom_cidrs(&mut self, direct: Vec<IpNet>, proxy: Vec<IpNet>) {
        self.custom_direct_cidrs = direct;
        self.custom_proxy_cidrs = proxy;
    }

    /// 核心分流决策算法
    pub fn evaluate(&self, dst_ip: IpAddr) -> RoutingAction {
        // 1. 本地回环与多播地址直接直连
        if is_private_or_local(dst_ip) {
            // 如果目标属于虚拟内网网段，判定为 Mesh
            if let Some(v6_net) = &self.virtual_network_v6 {
                if let IpAddr::V6(v6) = dst_ip {
                    if v6_net.contains(&v6) {
                        return RoutingAction::Mesh;
                    }
                }
            }
            if let Some(v4_net) = &self.virtual_network_v4 {
                if let IpAddr::V4(v4) = dst_ip {
                    if v4_net.contains(&v4) {
                        return RoutingAction::Mesh;
                    }
                }
            }
            // 其余本地局域网私有地址走本地直连
            return RoutingAction::Direct;
        }

        // 2. 自定义优先规则匹配
        for cidr in &self.custom_direct_cidrs {
            if cidr.contains(&dst_ip) {
                return RoutingAction::Direct;
            }
        }
        for cidr in &self.custom_proxy_cidrs {
            if cidr.contains(&dst_ip) {
                return RoutingAction::Proxy;
            }
        }

        // 3. 根据当前分流模式判定
        match self.mode {
            RoutingMode::MeshOnly => {
                // 仅局域网模式下，公网流量不处理 (Direct)
                RoutingAction::Direct
            }
            RoutingMode::GlobalProxy => {
                // 全局代理模式下，所有公网流量均走 Exit Node
                RoutingAction::Proxy
            }
            RoutingMode::BypassMainland => {
                // 绕过大陆模式：大陆 IP 直连，其余境外公网 IP 走 Exit Node
                if is_mainland_china_ip(dst_ip) {
                    RoutingAction::Direct
                } else {
                    RoutingAction::Proxy
                }
            }
        }
    }
}
