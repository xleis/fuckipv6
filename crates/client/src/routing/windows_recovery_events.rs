//! Windows network-change and sleep/resume event sources.
//!
//! The watchers only translate observed Windows state transitions into
//! [`RecoveryTrigger`] values. Recovery sequencing and resource mutation stay
//! in the coordinator and its platform backend. The Windows adapters poll the
//! IP Helper tables at a low frequency because there is no dependency-free
//! notification API that covers both route and address changes.

use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::sleep;
use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA, ERROR_SUCCESS, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetAdaptersAddresses, GetIpForwardTable2, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, MIB_IPPROTO_NETMGMT, NlroManual, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_INET,
};

use super::recovery::RecoveryTrigger;
use super::windows_route::{ROUTE_METRIC_BYPASS, ROUTE_METRIC_TUN};

const NETWORK_POLL_INTERVAL: Duration = Duration::from_secs(2);
const POWER_POLL_INTERVAL: Duration = Duration::from_secs(5);
const LISTENER_RETRY_DELAY: Duration = Duration::from_secs(5);
const SLEEP_GAP_THRESHOLD: Duration = Duration::from_secs(5);
const GAA_FLAGS: u32 =
    GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
const MAX_ADAPTER_TABLE_SIZE: u32 = 16 * 1024 * 1024;

/// A platform event source whose availability matters for honest recovery
/// diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsRecoveryEventSource {
    Network,
    Power,
}

impl WindowsRecoveryEventSource {
    fn label(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Power => "power",
        }
    }
}

/// Events emitted by the Windows recovery listeners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsRecoveryEvent {
    Trigger(RecoveryTrigger),
    SourceAvailable(WindowsRecoveryEventSource),
    SourceUnavailable(WindowsRecoveryEventSource),
}

/// Owns the background Windows state pollers and their bounded event channel.
pub struct WindowsRecoveryEventWatcher {
    events: mpsc::UnboundedReceiver<WindowsRecoveryEvent>,
    shutdown: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl WindowsRecoveryEventWatcher {
    /// Start the network-change and power pollers without blocking runtime
    /// startup. Each source retries independently after a transient failure.
    pub fn spawn() -> Self {
        let (events_tx, events) = mpsc::unbounded_channel();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let tasks = vec![
            spawn_source_supervisor(
                WindowsRecoveryEventSource::Network,
                events_tx.clone(),
                shutdown_rx.clone(),
            ),
            spawn_source_supervisor(
                WindowsRecoveryEventSource::Power,
                events_tx,
                shutdown_rx,
            ),
        ];
        Self {
            events,
            shutdown,
            tasks,
        }
    }

    pub async fn recv(&mut self) -> Option<WindowsRecoveryEvent> {
        self.events.recv().await
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown.send(true);
    }
}

impl Drop for WindowsRecoveryEventWatcher {
    fn drop(&mut self) {
        self.shutdown();
        for task in &self.tasks {
            task.abort();
        }
    }
}

fn spawn_source_supervisor(
    source: WindowsRecoveryEventSource,
    events: mpsc::UnboundedSender<WindowsRecoveryEvent>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *shutdown.borrow() {
                return;
            }

            let result = match source {
                WindowsRecoveryEventSource::Network => {
                    listen_for_network_changes(&events, &mut shutdown).await
                }
                WindowsRecoveryEventSource::Power => {
                    listen_for_sleep_wake(&events, &mut shutdown).await
                }
            };

            if let Err(error) = result {
                let _ = events.send(WindowsRecoveryEvent::SourceUnavailable(source));
                tracing::warn!(
                    "Windows 恢复事件源 {} 不可用，将在 {:?} 后重试: {error:#}",
                    source.label(),
                    LISTENER_RETRY_DELAY
                );
            }

            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
                _ = sleep(LISTENER_RETRY_DELAY) => {}
            }
        }
    })
}

async fn listen_for_sleep_wake(
    events: &mpsc::UnboundedSender<WindowsRecoveryEvent>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<()> {
    let _ = events.send(WindowsRecoveryEvent::SourceAvailable(
        WindowsRecoveryEventSource::Power,
    ));
    let mut last_wall = SystemTime::now();

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            _ = sleep(POWER_POLL_INTERVAL) => {
                let now = SystemTime::now();
                let wall_gap = now
                    .duration_since(last_wall)
                    .unwrap_or_default();
                last_wall = now;
                if wall_gap > POWER_POLL_INTERVAL + SLEEP_GAP_THRESHOLD {
                    let _ = events.send(WindowsRecoveryEvent::Trigger(
                        RecoveryTrigger::SleepWake,
                    ));
                }
            }
        }
    }
}

async fn listen_for_network_changes(
    events: &mpsc::UnboundedSender<WindowsRecoveryEvent>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<()> {
    let mut baseline = network_signature().context("读取 Windows 网络状态失败")?;
    let _ = events.send(WindowsRecoveryEvent::SourceAvailable(
        WindowsRecoveryEventSource::Network,
    ));
    let mut pending: Option<Vec<u8>> = None;

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            _ = sleep(NETWORK_POLL_INTERVAL) => {
                let current = network_signature().context("读取 Windows 网络状态失败")?;
                if current == baseline {
                    pending = None;
                    continue;
                }
                if pending.as_deref() == Some(current.as_slice()) {
                    baseline = current;
                    pending = None;
                    let _ = events.send(WindowsRecoveryEvent::Trigger(
                        RecoveryTrigger::NetworkChanged,
                    ));
                } else {
                    pending = Some(current);
                }
            }
        }
    }
}

/// Stable, compact description of the IPv4/IPv6 route and interface state that
/// affects the managed data path. The signature intentionally omits timestamps
/// and other volatile fields.
fn network_signature() -> Result<Vec<u8>> {
    let mut signature = Vec::new();
    append_route_table(&mut signature).context("读取 Windows 路由表失败")?;
    append_adapter_table(&mut signature).context("读取 Windows 网卡列表失败")?;
    Ok(signature)
}

struct RouteTableGuard(*mut MIB_IPFORWARD_TABLE2);

impl Drop for RouteTableGuard {
    fn drop(&mut self) {
        unsafe { FreeMibTable(self.0 as *const core::ffi::c_void) };
    }
}

fn append_route_table(signature: &mut Vec<u8>) -> Result<()> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let status = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
    if status != NO_ERROR {
        anyhow::bail!("GetIpForwardTable2 失败 (错误码: {status})");
    }
    if table.is_null() {
        anyhow::bail!("GetIpForwardTable2 返回空表");
    }
    let guard = RouteTableGuard(table);
    let count = unsafe { (*guard.0).NumEntries as usize };
    let rows = unsafe { (*guard.0).Table.as_ptr() };
    let mut keys = Vec::with_capacity(count);
    for index in 0..count {
        // SAFETY: `count` and `rows` come from the same owned MIB table.
        let row = unsafe { &*rows.add(index) };
        if is_managed_policy_route(row) {
            continue;
        }
        keys.push(route_row_key(row));
    }
    drop(guard);
    append_sorted_keys(signature, keys);
    Ok(())
}

fn is_managed_policy_route(row: &MIB_IPFORWARD_ROW2) -> bool {
    // Exclude routes managed by `WindowsRouteManager` (TUN `/1` split defaults,
    // TUN proxy overrides, and physical bypass host/CIDR routes) so activating
    // global proxy or updating peer/relay bypasses does not self-trigger
    // `RecoveryTrigger::NetworkChanged` on the next polling cycle.
    // Never skip `/0` default routes so physical default-gateway changes are
    // always observed.
    if row.DestinationPrefix.PrefixLength == 0
        || row.Protocol != MIB_IPPROTO_NETMGMT
        || row.Origin != NlroManual
    {
        return false;
    }
    if row.Metric == ROUTE_METRIC_BYPASS {
        return true;
    }
    row.Metric == ROUTE_METRIC_TUN && is_unspecified_sockaddr(&row.NextHop)
}

fn is_unspecified_sockaddr(address: &SOCKADDR_INET) -> bool {
    // SAFETY: `si_family` tags the active union field.
    unsafe {
        match address.si_family {
            AF_INET => address.Ipv4.sin_addr.S_un.S_addr == 0,
            AF_INET6 => address.Ipv6.sin6_addr.u.Byte.iter().all(|&byte| byte == 0),
            _ => false,
        }
    }
}

fn append_sorted_keys(signature: &mut Vec<u8>, mut keys: Vec<Vec<u8>>) {
    keys.sort();
    for key in keys {
        signature.extend_from_slice(&(key.len() as u32).to_le_bytes());
        signature.extend_from_slice(&key);
    }
}

fn route_row_key(row: &MIB_IPFORWARD_ROW2) -> Vec<u8> {
    let mut key = Vec::with_capacity(64);
    // SAFETY: NET_LUID_LH is a union; all fields are plain bytes.
    let luid = unsafe { row.InterfaceLuid.Value };
    key.extend_from_slice(&luid.to_le_bytes());
    key.extend_from_slice(&row.InterfaceIndex.to_le_bytes());
    append_sockaddr_inet(&mut key, &row.DestinationPrefix.Prefix);
    key.push(row.DestinationPrefix.PrefixLength);
    append_sockaddr_inet(&mut key, &row.NextHop);
    key.push(row.SitePrefixLength);
    key.extend_from_slice(&row.Metric.to_le_bytes());
    key.extend_from_slice(&row.Protocol.to_le_bytes());
    key.push(row.Loopback);
    key
}

fn append_sockaddr_inet(signature: &mut Vec<u8>, address: &SOCKADDR_INET) {
    // SAFETY: SOCKADDR_INET is tagged by si_family; only the matching branch is
    // read.
    let family = unsafe { address.si_family };
    signature.extend_from_slice(&family.to_le_bytes());
    match family {
        AF_INET => {
            // SAFETY: family was checked above.
            let ipv4 = unsafe { address.Ipv4 };
            // SAFETY: IN_ADDR is a union; S_addr is the IPv4 address word.
            let word = unsafe { ipv4.sin_addr.S_un.S_addr };
            signature.extend_from_slice(&word.to_ne_bytes());
        }
        AF_INET6 => {
            // SAFETY: family was checked above.
            let ipv6 = unsafe { address.Ipv6 };
            // SAFETY: IN6_ADDR exposes its 16 address bytes.
            let bytes = unsafe { ipv6.sin6_addr.u.Byte };
            signature.extend_from_slice(&bytes);
        }
        _ => {}
    }
}

fn append_adapter_table(signature: &mut Vec<u8>) -> Result<()> {
    let mut size = 16 * 1024u32;
    loop {
        let words = (size as usize).div_ceil(8).max(1);
        let mut buffer = vec![0u64; words];
        let mut required = size;
        // SAFETY: the buffer is sized in bytes and aligned for
        // IP_ADAPTER_ADDRESSES_LH; the API writes at most `size` bytes.
        let status = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAGS,
                std::ptr::null(),
                buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut required,
            )
        };
        match status {
            ERROR_SUCCESS => {
                let mut keys = Vec::new();
                // SAFETY: the API returned a linked list inside `buffer`.
                let mut current =
                    buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
                while !current.is_null() {
                    let adapter = unsafe { &*current };
                    keys.push(adapter_key(adapter));
                    current = adapter.Next;
                }
                append_sorted_keys(signature, keys);
                return Ok(());
            }
            ERROR_BUFFER_OVERFLOW | ERROR_INSUFFICIENT_BUFFER => {
                size = required.max(size.saturating_mul(2));
                if size > MAX_ADAPTER_TABLE_SIZE {
                    anyhow::bail!("Windows 网卡列表超过最大读取大小");
                }
            }
            ERROR_NO_DATA => return Ok(()),
            other => anyhow::bail!("GetAdaptersAddresses 失败 (错误码: {other})"),
        }
    }
}

fn adapter_key(adapter: &IP_ADAPTER_ADDRESSES_LH) -> Vec<u8> {
    let mut key = Vec::with_capacity(96);
    // SAFETY: unions contain plain data.
    let luid = unsafe { adapter.Luid.Value };
    key.extend_from_slice(&luid.to_le_bytes());
    // SAFETY: the header union exposes IfIndex for the LH layout.
    let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
    key.extend_from_slice(&if_index.to_le_bytes());
    key.extend_from_slice(&adapter.OperStatus.to_le_bytes());
    key.extend_from_slice(&adapter.Ipv4Metric.to_le_bytes());
    key.extend_from_slice(&adapter.Ipv6Metric.to_le_bytes());

    let mut addresses = Vec::new();
    let mut current = adapter.FirstUnicastAddress;
    while !current.is_null() {
        // SAFETY: the API returned a linked list tied to the adapter buffer.
        let entry = unsafe { &*current };
        addresses.push(unicast_address_key(entry));
        current = entry.Next;
    }
    addresses.sort();
    for address in addresses {
        key.extend_from_slice(&(address.len() as u32).to_le_bytes());
        key.extend_from_slice(&address);
    }
    key
}

fn unicast_address_key(entry: &windows_sys::Win32::NetworkManagement::IpHelper::IP_ADAPTER_UNICAST_ADDRESS_LH) -> Vec<u8> {
    let mut key = Vec::with_capacity(24);
    let socket = entry.Address;
    if !socket.lpSockaddr.is_null() {
        // SAFETY: SOCKET_ADDRESS points at a sockaddr owned by the adapter
        // buffer; the family decides which concrete layout is valid.
        let sockaddr = unsafe { &*socket.lpSockaddr };
        let family = sockaddr.sa_family;
        key.extend_from_slice(&family.to_le_bytes());
        match family {
            AF_INET => {
                // SAFETY: family was checked above.
                let ipv4 = unsafe { &*(socket.lpSockaddr as *const SOCKADDR_IN) };
                // SAFETY: IN_ADDR is a union; S_addr is the IPv4 word.
                let word = unsafe { ipv4.sin_addr.S_un.S_addr };
                key.extend_from_slice(&word.to_ne_bytes());
            }
            AF_INET6 => {
                // SAFETY: family was checked above.
                let ipv6 = unsafe { &*(socket.lpSockaddr as *const SOCKADDR_IN6) };
                // SAFETY: IN6_ADDR exposes its 16 address bytes.
                let bytes = unsafe { ipv6.sin6_addr.u.Byte };
                key.extend_from_slice(&bytes);
            }
            _ => {}
        }
    }
    key.push(entry.OnLinkPrefixLength);
    key
}
