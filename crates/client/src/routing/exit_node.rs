use fuckipv6_common::{ExitNodeConfig, PeerInfo};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use tokio::sync::Notify;

/// 出口网关管理器
#[derive(Debug, Clone)]
pub struct ExitNodeManager {
    config: ExitNodeConfig,
    enabled_flag: Arc<AtomicBool>,
    allow_lan_access_flag: Arc<AtomicBool>,
    draining_flag: Arc<AtomicBool>,
    allowed_clients: Arc<RwLock<Vec<String>>>,
    session_cancel: Arc<Notify>,
}

impl ExitNodeManager {
    /// 创建出口网关管理器
    pub fn new(config: ExitNodeConfig) -> Self {
        let enabled_flag = Arc::new(AtomicBool::new(config.enabled));
        let allow_lan_access_flag = Arc::new(AtomicBool::new(config.allow_lan_access));
        let draining_flag = Arc::new(AtomicBool::new(false));
        let allowed_clients = Arc::new(RwLock::new(config.allowed_clients.clone()));
        let session_cancel = Arc::new(Notify::new());
        Self {
            config,
            enabled_flag,
            allow_lan_access_flag,
            draining_flag,
            allowed_clients,
            session_cancel,
        }
    }

    /// 共享原子开关，供内部 L4 Exit 代理服务端实时感知启停状态
    pub fn enabled_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.enabled_flag)
    }

    /// 共享原子开关，供内部 L4 Exit 代理服务端实时感知是否允许访问物理局域网
    pub fn allow_lan_access_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.allow_lan_access_flag)
    }

    /// 共享原子开关，供内部 L4 Exit 代理服务端在排空期间拒收新连接但保留存量连接
    pub fn draining_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.draining_flag)
    }

    /// 共享白名单列表，供内部 L4 Exit 代理服务端校验客户端准入
    pub fn allowed_clients_handle(&self) -> Arc<RwLock<Vec<String>>> {
        Arc::clone(&self.allowed_clients)
    }

    /// 关闭 Exit 时主动终止所有已建立 L4 代理会话的通知句柄
    pub fn session_cancel(&self) -> Arc<Notify> {
        Arc::clone(&self.session_cancel)
    }

    /// 当前节点是否声明为出口网关
    pub fn is_exit_node(&self) -> bool {
        self.config.enabled
    }

    /// 当前节点是否启用了出口网关模式
    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// 热更新本机出口网关声明，保留白名单与其他出口配置。
    pub fn set_enabled(&mut self, enabled: bool) {
        let was_enabled = self.config.enabled;
        self.config.enabled = enabled;
        self.enabled_flag.store(enabled, Ordering::Release);
        if !enabled {
            self.draining_flag.store(false, Ordering::Release);
            if was_enabled {
                self.session_cancel.notify_waiters();
            }
        }
    }

    /// 更新排空状态：排空期间拒绝新的 L4 代理连接，但允许已有流完成收尾。
    pub fn set_draining(&self, draining: bool) {
        self.draining_flag.store(draining, Ordering::Release);
    }

    /// 是否允许获准客户端访问出口节点所在物理局域网。
    pub fn allows_lan_access(&self) -> bool {
        self.config.enabled && self.config.allow_lan_access
    }

    /// 校验指定客户端是否有权限通过当前节点作为出口上网
    pub fn is_client_allowed(&self, client_id: &str) -> bool {
        if !self.config.enabled {
            return false;
        }
        client_matches_allowlist(&self.config.allowed_clients, client_id)
    }

    /// 根据配置匹配指定的出口节点对等虚拟 IP
    pub fn resolve_exit_node_target(
        &self,
        peers: &HashMap<Ipv6Addr, PeerInfo>,
        configured_target: Option<&str>,
    ) -> Option<Ipv6Addr> {
        let target = configured_target?;
        let target = target.trim();
        if target.is_empty() {
            return None;
        }

        // 1. 尝试直接解析为虚拟 IPv6
        if let Ok(ip) = target.parse::<Ipv6Addr>() {
            if peers.contains_key(&ip) {
                return Some(ip);
            }
        }

        // 2. 尝试解析为虚拟 IPv4 并在 peers 中查找对应的主 IPv6
        if let Ok(v4) = target.parse::<std::net::Ipv4Addr>() {
            for (v6, peer) in peers {
                if peer.virtual_ips.ipv4 == Some(v4) {
                    return Some(*v6);
                }
            }
        }

        // 3. 尝试按 ClientId 查找
        for (v6, peer) in peers {
            if peer.client_id == target {
                return Some(*v6);
            }
        }

        // 4. 如果没有找到精确匹配，但配置了 exit_node，尝试查找带有 exit 标记或默认第一个在线 peer
        None
    }

    /// 从切片列表中匹配指定的出口节点对等虚拟 IP
    pub fn resolve_exit_node_from_slice(
        &self,
        peers: &[PeerInfo],
        configured_target: Option<&str>,
    ) -> Option<Ipv6Addr> {
        let target = configured_target?;
        let target = target.trim();
        if target.is_empty() {
            return None;
        }

        if let Ok(ip) = target.parse::<Ipv6Addr>() {
            if peers.iter().any(|p| p.virtual_ip == ip) {
                return Some(ip);
            }
        }

        if let Ok(v4) = target.parse::<std::net::Ipv4Addr>() {
            for peer in peers {
                if peer.virtual_ips.ipv4 == Some(v4) {
                    return Some(peer.virtual_ip);
                }
            }
        }

        for peer in peers {
            if peer.client_id == target {
                return Some(peer.virtual_ip);
            }
        }

        None
    }

    /// 判断目的地址是否允许由出口网关转发。
    ///
    /// 公网地址默认允许；真实私有局域网仅在 `allow_lan_access` 开启时允许。
    /// 无论配置如何，回环、链路本地、组播、广播、未指定及保留地址始终拒绝。
    /// 调用方仍需先排除虚拟网络地址，避免把 Mesh 流量误判为 Exit 流量。
    pub fn should_forward_as_exit(&self, dst_ip: IpAddr) -> bool {
        if !self.config.enabled {
            return false;
        }
        is_exit_target_ip_allowed(dst_ip, self.config.allow_lan_access)
    }
}

pub fn client_matches_allowlist(allowed_clients: &[String], client_id: &str) -> bool {
    if allowed_clients.is_empty() {
        return true;
    }
    let normalized = client_id
        .trim()
        .strip_prefix("node_")
        .unwrap_or(client_id.trim());
    allowed_clients.iter().any(|entry| {
        let candidate = entry.trim();
        let candidate_norm = candidate.strip_prefix("node_").unwrap_or(candidate);
        !candidate.is_empty()
            && (candidate == client_id.trim() || candidate_norm == normalized)
    })
}

/// Pure exit-destination IP filter shared by kernel raw-IP forwarding and the
/// user-space L4 `ExitProxyServer`.
///
/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1`,
/// `::ffff:169.254.169.254`, etc.) before validation so mapped addresses cannot
/// bypass loopback, cloud-metadata/link-local, or private-LAN denials.
pub fn is_exit_target_ip_allowed(dst_ip: IpAddr, allow_lan_access: bool) -> bool {
    let dst_ip = dst_ip.to_canonical();
    let safe_unicast = match dst_ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && !v4.is_documentation()
                && !(octets[0] == 198 && (octets[1] & 0xfe) == 18) // 198.18.0.0/15
                && octets[0] != 0
                && octets[0] < 240
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
                || (segs[0] == 0x0064
                    && segs[1] == 0xff9b
                    && segs[2] == 0
                    && segs[3] == 0
                    && segs[4] == 0
                    && segs[5] == 0)
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001))
        }
    };
    if !safe_unicast {
        return false;
    }

    if !fuckipv6_common::routing::is_private_or_local(dst_ip) {
        return true;
    }

    if !allow_lan_access {
        return false;
    }

    match dst_ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}
