//! Bounded local evidence collection for DNS, IPv4 and IPv6 leak checks.
//!
//! The collector reads host state only to produce sanitized domain evidence.
//! Raw command output, resolver addresses, interface names and stderr never
//! cross this module's public boundary. Controlled and application-behavior
//! probes are injected and remain explicitly `NotTested` when unavailable.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::Duration;
use std::time::Instant;

use fuckipv6_common::domain::{
    LeakDetectionDnsMode, LeakDetectionEnvironment, LeakDetectionEvidence,
    LeakDetectionEvidenceState, LeakDetectionIsolationAction, LeakDetectionPlatform,
    LeakDetectionSnapshot, LeakDetectionSource, LeakDetectionTarget,
};
#[cfg(target_os = "linux")]
use tokio::process::Command;
use tokio::time::timeout;

pub(crate) const LEAK_DETECTION_COMMAND_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) const LEAK_DETECTION_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

const LEAK_PROBE_APPLICATION_DNS_URL: &str = "FUCKIPV6_LEAK_PROBE_APPLICATION_DNS_URL";
const LEAK_PROBE_IPV4_CONTROLLED_URL: &str = "FUCKIPV6_LEAK_PROBE_IPV4_CONTROLLED_URL";
const LEAK_PROBE_IPV4_EXPECTED_SOURCE: &str = "FUCKIPV6_LEAK_PROBE_IPV4_EXPECTED_SOURCE";
const LEAK_PROBE_IPV4_EXTERNAL_URL: &str = "FUCKIPV6_LEAK_PROBE_IPV4_EXTERNAL_URL";
const LEAK_PROBE_IPV6_CONTROLLED_URL: &str = "FUCKIPV6_LEAK_PROBE_IPV6_CONTROLLED_URL";
const LEAK_PROBE_IPV6_EXPECTED_SOURCE: &str = "FUCKIPV6_LEAK_PROBE_IPV6_EXPECTED_SOURCE";
const LEAK_PROBE_IPV6_EXTERNAL_URL: &str = "FUCKIPV6_LEAK_PROBE_IPV6_EXTERNAL_URL";
const LEAK_PROBE_RESPONSE_BODY_LIMIT: usize = 256;

type LeakProbeFuture<'a> = Pin<Box<dyn Future<Output = LeakProbeOutcome> + Send + 'a>>;

/// Inputs that must come from authoritative node runtime state rather than UI
/// inference. Interface names are used only for the local comparison and are
/// never serialized into the returned evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LeakDetectionContext {
    pub(crate) protected_path_active: bool,
    pub(crate) protected_interfaces: Vec<String>,
}

impl LeakDetectionContext {
    pub(crate) fn new(protected_path_active: bool, mut protected_interfaces: Vec<String>) -> Self {
        protected_interfaces.retain(|name| valid_interface_name(name));
        protected_interfaces.sort();
        protected_interfaces.dedup();
        Self {
            protected_path_active,
            protected_interfaces,
        }
    }
}

/// Sanitized outcome returned by an injected controlled/application probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LeakProbeOutcome {
    pub(crate) state: LeakDetectionEvidenceState,
    pub(crate) duration_ms: u64,
    pub(crate) error_code: Option<String>,
}

impl LeakProbeOutcome {
    pub(crate) fn not_tested(error_code: impl Into<String>) -> Self {
        Self {
            state: LeakDetectionEvidenceState::NotTested,
            duration_ms: 0,
            error_code: Some(error_code.into()),
        }
    }
}

/// The production probe boundary is deliberately separate from local host
/// inspection. Implementations must not return raw targets, addresses or
/// stderr in `error_code`.
pub(crate) trait LeakDetectionProbeRunner: Send + Sync {
    fn probe<'a>(
        &'a self,
        target: LeakDetectionTarget,
        observed_at_unix_ms: u64,
    ) -> LeakProbeFuture<'a>;
}

#[derive(Debug, Clone)]
enum HttpLeakProbe {
    Reachability {
        url: String,
    },
    ExpectedSource {
        url: String,
        expected_source: IpAddr,
    },
}

/// Deployment-controlled HTTP probes. URLs and expected addresses remain in
/// process configuration and are never copied into public evidence.
#[derive(Debug, Clone, Default)]
pub(crate) struct ConfiguredLeakDetectionProbeRunner {
    probes: BTreeMap<LeakDetectionTarget, HttpLeakProbe>,
}

impl ConfiguredLeakDetectionProbeRunner {
    pub(crate) fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    fn from_lookup(mut lookup: impl FnMut(&str) -> Option<String>) -> Self {
        let mut probes = BTreeMap::new();
        if let Some(url) = non_empty(lookup(LEAK_PROBE_APPLICATION_DNS_URL)) {
            probes.insert(
                LeakDetectionTarget::BrowserApplicationDns,
                HttpLeakProbe::Reachability { url },
            );
        }
        insert_controlled_probe(
            &mut probes,
            LeakDetectionTarget::Ipv4ControlledLeakService,
            non_empty(lookup(LEAK_PROBE_IPV4_CONTROLLED_URL)),
            non_empty(lookup(LEAK_PROBE_IPV4_EXPECTED_SOURCE)),
            IpFamily::Ipv4,
        );
        if let Some(url) = non_empty(lookup(LEAK_PROBE_IPV4_EXTERNAL_URL)) {
            probes.insert(
                LeakDetectionTarget::Ipv4ExternalTarget,
                HttpLeakProbe::Reachability { url },
            );
        }
        insert_controlled_probe(
            &mut probes,
            LeakDetectionTarget::Ipv6ControlledLeakService,
            non_empty(lookup(LEAK_PROBE_IPV6_CONTROLLED_URL)),
            non_empty(lookup(LEAK_PROBE_IPV6_EXPECTED_SOURCE)),
            IpFamily::Ipv6,
        );
        if let Some(url) = non_empty(lookup(LEAK_PROBE_IPV6_EXTERNAL_URL)) {
            probes.insert(
                LeakDetectionTarget::Ipv6ExternalTarget,
                HttpLeakProbe::Reachability { url },
            );
        }
        Self { probes }
    }

    async fn run(&self, target: LeakDetectionTarget) -> LeakProbeOutcome {
        let Some(probe) = self.probes.get(&target) else {
            return LeakProbeOutcome::not_tested("leak_detection.probe_not_configured");
        };
        run_http_probe(probe, target_family(target)).await
    }
}

fn target_family(target: LeakDetectionTarget) -> Option<IpFamily> {
    match target {
        LeakDetectionTarget::Ipv4Carrier
        | LeakDetectionTarget::Ipv4SourceAddress
        | LeakDetectionTarget::Ipv4DefaultRoute
        | LeakDetectionTarget::Ipv4ControlledLeakService
        | LeakDetectionTarget::Ipv4ExternalTarget => Some(IpFamily::Ipv4),
        LeakDetectionTarget::Ipv6Carrier
        | LeakDetectionTarget::Ipv6SourceAddress
        | LeakDetectionTarget::Ipv6DefaultRoute
        | LeakDetectionTarget::Ipv6ControlledLeakService
        | LeakDetectionTarget::Ipv6ExternalTarget => Some(IpFamily::Ipv6),
        LeakDetectionTarget::DnsResolver | LeakDetectionTarget::BrowserApplicationDns => None,
    }
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.trim().is_empty())
}

fn insert_controlled_probe(
    probes: &mut BTreeMap<LeakDetectionTarget, HttpLeakProbe>,
    target: LeakDetectionTarget,
    url: Option<String>,
    expected_source: Option<String>,
    family: IpFamily,
) {
    let (Some(url), Some(expected_source)) = (url, expected_source) else {
        return;
    };
    let Ok(expected_source) = expected_source.parse::<IpAddr>() else {
        return;
    };
    if family == IpFamily::Ipv4 && !expected_source.is_ipv4()
        || family == IpFamily::Ipv6 && !expected_source.is_ipv6()
    {
        return;
    }
    probes.insert(
        target,
        HttpLeakProbe::ExpectedSource {
            url,
            expected_source,
        },
    );
}

impl LeakDetectionProbeRunner for ConfiguredLeakDetectionProbeRunner {
    fn probe<'a>(
        &'a self,
        target: LeakDetectionTarget,
        _observed_at_unix_ms: u64,
    ) -> LeakProbeFuture<'a> {
        Box::pin(self.run(target))
    }
}

async fn run_http_probe(probe: &HttpLeakProbe, family: Option<IpFamily>) -> LeakProbeOutcome {
    let started = Instant::now();
    let (url_text, expected_source) = match probe {
        HttpLeakProbe::Reachability { url } => (url.as_str(), None),
        HttpLeakProbe::ExpectedSource {
            url,
            expected_source,
        } => (url.as_str(), Some(*expected_source)),
    };
    let parsed = match reqwest::Url::parse(url_text) {
        Ok(url) if matches!(url.scheme(), "http" | "https") => url,
        _ => return probe_inconclusive(started, "leak_detection.probe_configuration_invalid"),
    };
    let Some(host) = parsed.host_str().map(str::to_string) else {
        return probe_inconclusive(started, "leak_detection.probe_configuration_invalid");
    };
    let Some(port) = parsed.port_or_known_default() else {
        return probe_inconclusive(started, "leak_detection.probe_configuration_invalid");
    };
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(LEAK_DETECTION_COMMAND_TIMEOUT);
    if let Some(family) = family {
        let Some(resolved) = resolve_family_address(&host, port, family).await else {
            return probe_inconclusive(started, "leak_detection.probe_dns_failed");
        };
        builder = builder.resolve(&host, resolved);
    }
    let client = match builder.build() {
        Ok(client) => client,
        Err(_) => return probe_inconclusive(started, "leak_detection.probe_client_failed"),
    };
    let response = match client.get(parsed).send().await {
        Ok(response) => response,
        Err(error) if error.is_timeout() => {
            return probe_inconclusive(started, "leak_detection.probe_timeout")
        }
        Err(error) if error.is_connect() => {
            return probe_inconclusive(started, "leak_detection.probe_connect_failed")
        }
        Err(_) => return probe_inconclusive(started, "leak_detection.probe_request_failed"),
    };
    if !response.status().is_success() {
        return probe_inconclusive(started, "leak_detection.probe_http_status");
    }
    if let Some(expected_source) = expected_source {
        let body = match bounded_response_body(response).await {
            Some(body) => body,
            None => return probe_inconclusive(started, "leak_detection.probe_response_invalid"),
        };
        let observed = body.trim().trim_matches(['[', ']']).parse::<IpAddr>().ok();
        if observed != Some(expected_source) {
            return probe_failed(started, "leak_detection.probe_source_mismatch");
        }
    }
    LeakProbeOutcome {
        state: LeakDetectionEvidenceState::Passed,
        duration_ms: elapsed_ms(started),
        error_code: None,
    }
}

async fn resolve_family_address(
    host: &str,
    port: u16,
    family: IpFamily,
) -> Option<std::net::SocketAddr> {
    let literal = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(address) = literal.parse::<IpAddr>() {
        return family_matches(address, family).then(|| std::net::SocketAddr::new(address, port));
    }
    tokio::net::lookup_host((host, port))
        .await
        .ok()?
        .find(|address| family_matches(address.ip(), family))
}

fn family_matches(address: IpAddr, family: IpFamily) -> bool {
    match family {
        IpFamily::Ipv4 => address.is_ipv4(),
        IpFamily::Ipv6 => address.is_ipv6(),
    }
}

async fn bounded_response_body(mut response: reqwest::Response) -> Option<String> {
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if body.len().saturating_add(chunk.len()) > LEAK_PROBE_RESPONSE_BODY_LIMIT {
                    return None;
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return None,
        }
    }
    String::from_utf8(body).ok()
}

fn probe_failed(started: Instant, error_code: &'static str) -> LeakProbeOutcome {
    LeakProbeOutcome {
        state: LeakDetectionEvidenceState::Failed,
        duration_ms: elapsed_ms(started),
        error_code: Some(error_code.into()),
    }
}

fn probe_inconclusive(started: Instant, error_code: &'static str) -> LeakProbeOutcome {
    LeakProbeOutcome {
        state: LeakDetectionEvidenceState::NotTested,
        duration_ms: elapsed_ms(started),
        error_code: Some(error_code.into()),
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Collect local evidence with deployment-configured probes. Missing probes
/// remain `NotTested`, so the resulting snapshot cannot be reported as leak-free
/// until every required path has actual evidence.
pub(crate) async fn collect_leak_detection(
    context: LeakDetectionContext,
    observed_at_unix_ms: u64,
) -> LeakDetectionSnapshot {
    let probes = ConfiguredLeakDetectionProbeRunner::from_env();
    collect_leak_detection_with_probes(context, observed_at_unix_ms, &probes).await
}

pub(crate) async fn collect_leak_detection_with_probes(
    context: LeakDetectionContext,
    observed_at_unix_ms: u64,
    probes: &(dyn LeakDetectionProbeRunner + '_),
) -> LeakDetectionSnapshot {
    #[cfg(target_os = "linux")]
    {
        collect_linux_leak_detection(context, observed_at_unix_ms, probes).await
    }
    #[cfg(target_os = "windows")]
    {
        collect_windows_leak_detection(context, observed_at_unix_ms, probes).await
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        collect_unsupported_leak_detection(context, observed_at_unix_ms, probes).await
    }
}

#[cfg(target_os = "linux")]
async fn collect_linux_leak_detection(
    context: LeakDetectionContext,
    observed_at_unix_ms: u64,
    probes: &(dyn LeakDetectionProbeRunner + '_),
) -> LeakDetectionSnapshot {
    let (v4_addresses, v4_rules, v4_routes, v6_addresses, v6_rules, v6_routes) = tokio::join!(
        run_ip_query(&["-4", "-o", "addr", "show"]),
        run_ip_query(&["-4", "rule", "show"]),
        run_ip_query(&["-4", "route", "show", "table", "all"]),
        run_ip_query(&["-6", "-o", "addr", "show"]),
        run_ip_query(&["-6", "rule", "show"]),
        run_ip_query(&["-6", "route", "show", "table", "all"]),
    );
    let dns = local_dns_observation();

    let v4 = observe_family(
        IpFamily::Ipv4,
        &context.protected_interfaces,
        &v4_addresses,
        &v4_rules,
        &v4_routes,
    );
    let v6 = observe_family(
        IpFamily::Ipv6,
        &context.protected_interfaces,
        &v6_addresses,
        &v6_rules,
        &v6_routes,
    );
    build_snapshot(
        LeakDetectionPlatform::Linux,
        context,
        observed_at_unix_ms,
        dns,
        v4,
        v6,
        probes,
    )
    .await
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
async fn collect_unsupported_leak_detection(
    context: LeakDetectionContext,
    observed_at_unix_ms: u64,
    probes: &(dyn LeakDetectionProbeRunner + '_),
) -> LeakDetectionSnapshot {
    let platform = if cfg!(target_os = "windows") {
        LeakDetectionPlatform::Windows
    } else if cfg!(target_os = "macos") {
        LeakDetectionPlatform::Macos
    } else {
        LeakDetectionPlatform::Other
    };
    let probe_outcomes = run_probes(
        probes,
        &[LeakDetectionTarget::BrowserApplicationDns],
        observed_at_unix_ms,
    )
    .await;
    let dns = DnsObservation {
        mode: LeakDetectionDnsMode::Unmanaged,
        state: LeakDetectionEvidenceState::Unsupported,
        source: LeakDetectionSource::SystemResolver,
        error_code: Some("leak_detection.platform_unsupported".into()),
    };
    let v4 = FamilyObservation::unsupported(IpFamily::Ipv4);
    let v6 = FamilyObservation::unsupported(IpFamily::Ipv6);
    build_snapshot_with_probe_outcomes(
        platform,
        context,
        observed_at_unix_ms,
        dns,
        v4,
        v6,
        &probe_outcomes,
    )
}

#[cfg(target_os = "windows")]
async fn collect_windows_leak_detection(
    context: LeakDetectionContext,
    observed_at_unix_ms: u64,
    probes: &(dyn LeakDetectionProbeRunner + '_),
) -> LeakDetectionSnapshot {
    let dns = local_dns_observation();
    let (v4, v6) = observe_windows_host(&context.protected_interfaces);
    build_snapshot(
        LeakDetectionPlatform::Windows,
        context,
        observed_at_unix_ms,
        dns,
        v4,
        v6,
        probes,
    )
    .await
}

#[cfg(target_os = "windows")]
fn observe_windows_host(protected_interfaces: &[String]) -> (FamilyObservation, FamilyObservation) {
    use super::windows_route::{interface_luid_and_index, Family as RouteFamily};

    let protected_luids = protected_interfaces
        .iter()
        .filter_map(|name| interface_luid_and_index(name).ok().map(|(luid, _)| luid))
        .collect::<BTreeSet<_>>();
    let v4 = observe_windows_family(IpFamily::Ipv4, RouteFamily::V4, &protected_luids);
    let v6 = observe_windows_family(IpFamily::Ipv6, RouteFamily::V6, &protected_luids);
    (v4, v6)
}

#[cfg(target_os = "windows")]
struct WindowsRouteObservation {
    any_default_route: bool,
    protected_default_route: bool,
    protected_default_selected: bool,
}

#[cfg(target_os = "windows")]
fn observe_windows_family(
    family: IpFamily,
    route_family: super::windows_route::Family,
    protected_luids: &BTreeSet<u64>,
) -> FamilyObservation {
    use super::windows_route::route_table_entries;

    let address_result = windows_protected_address_present(family, protected_luids);
    let route_result = route_table_entries(route_family)
        .map(|entries| observe_windows_routes(family, &entries, protected_luids))
        .map_err(|_| "leak_detection.ip_route_unavailable".to_string());
    let address_error = address_result.as_ref().err().cloned();
    let route_error = route_result.as_ref().err().cloned();
    let has_protected_source = address_result.as_ref().copied().unwrap_or(false);
    let route_observation = route_result.as_ref().ok();
    let any_default_route =
        route_observation.is_some_and(|observation| observation.any_default_route);
    let protected_default_route =
        route_observation.is_some_and(|observation| observation.protected_default_route);
    let protected_default_selected =
        route_observation.is_some_and(|observation| observation.protected_default_selected);

    let (carrier_state, carrier_error, carrier_isolation) = if has_protected_source {
        (LeakDetectionEvidenceState::Passed, None, None)
    } else if route_observation.is_some() && any_default_route {
        (
            LeakDetectionEvidenceState::Failed,
            Some(format!(
                "leak_detection.{}_carrier_outside_protected_path",
                family.label()
            )),
            None,
        )
    } else {
        let isolation = (family == IpFamily::Ipv6
            && address_result.is_ok()
            && route_observation.is_some()
            && !any_default_route)
            .then_some(LeakDetectionIsolationAction::BlockedUnavailableIpv6);
        (
            LeakDetectionEvidenceState::Unsupported,
            address_error.clone().or_else(|| {
                Some(format!(
                    "leak_detection.{}_carrier_unavailable",
                    family.label()
                ))
            }),
            isolation,
        )
    };

    let (source_state, source_error) = if has_protected_source {
        (LeakDetectionEvidenceState::Passed, None)
    } else {
        (
            LeakDetectionEvidenceState::NotTested,
            address_error.clone().or_else(|| {
                Some(format!(
                    "leak_detection.{}_source_not_observed",
                    family.label()
                ))
            }),
        )
    };

    let (route_state, route_error) = if !has_protected_source {
        (
            LeakDetectionEvidenceState::NotTested,
            route_error
                .clone()
                .or_else(|| Some("leak_detection.carrier_not_available".into())),
        )
    } else if protected_default_selected {
        (LeakDetectionEvidenceState::Passed, None)
    } else if route_error.is_some() {
        (LeakDetectionEvidenceState::Unsupported, route_error.clone())
    } else if any_default_route || protected_default_route {
        (
            LeakDetectionEvidenceState::Failed,
            Some(if protected_default_route {
                format!(
                    "leak_detection.{}_protected_route_not_selected",
                    family.label()
                )
            } else {
                format!(
                    "leak_detection.{}_default_route_outside_protected_path",
                    family.label()
                )
            }),
        )
    } else {
        (
            LeakDetectionEvidenceState::Unsupported,
            Some(format!(
                "leak_detection.{}_default_route_unavailable",
                family.label()
            )),
        )
    };

    FamilyObservation {
        family,
        carrier_available: has_protected_source,
        carrier_state,
        carrier_error,
        carrier_isolation,
        source_state,
        source_error,
        route_state,
        route_error,
    }
}

#[cfg(target_os = "windows")]
fn observe_windows_routes(
    family: IpFamily,
    entries: &[super::windows_route::RouteTableEntry],
    protected_luids: &BTreeSet<u64>,
) -> WindowsRouteObservation {
    let mut any_default_route = false;
    let mut protected_default_present = false;
    let mut best_default_metric: Option<u32> = None;
    let mut best_default_protected = false;
    let mut split_default_mask = 0u8;
    for entry in entries {
        let protected = protected_luids.contains(&entry.interface_luid);
        let prefix_len = entry.destination.prefix_len();
        if prefix_len == 0 {
            any_default_route = true;
            protected_default_present |= protected;
            match best_default_metric {
                Some(metric) if metric < entry.metric => {}
                Some(metric) if metric == entry.metric => {
                    best_default_protected |= protected;
                }
                _ => {
                    best_default_metric = Some(entry.metric);
                    best_default_protected = protected;
                }
            }
            continue;
        }
        if prefix_len == 1 && protected {
            match (family, entry.destination.network()) {
                (IpFamily::Ipv4, IpAddr::V4(address)) => {
                    if address.octets() == [0, 0, 0, 0] {
                        split_default_mask |= 0b01;
                    } else if address.octets() == [128, 0, 0, 0] {
                        split_default_mask |= 0b10;
                    }
                }
                (IpFamily::Ipv6, IpAddr::V6(address)) => {
                    let segments = address.segments();
                    if segments == [0; 8] {
                        split_default_mask |= 0b01;
                    } else if segments == [0x8000, 0, 0, 0, 0, 0, 0, 0] {
                        split_default_mask |= 0b10;
                    }
                }
                _ => {}
            }
        }
    }
    let split_default_selected = split_default_mask == 0b11;
    WindowsRouteObservation {
        any_default_route,
        protected_default_route: protected_default_present || split_default_selected,
        protected_default_selected: split_default_selected
            || (any_default_route && best_default_protected),
    }
}

#[cfg(target_os = "windows")]
fn windows_protected_address_present(
    family: IpFamily,
    protected_luids: &BTreeSet<u64>,
) -> Result<bool, String> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let af = match family {
        IpFamily::Ipv4 => AF_INET,
        IpFamily::Ipv6 => AF_INET6,
    };
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    let result = unsafe { GetUnicastIpAddressTable(af, &mut table) };
    if result != NO_ERROR {
        return Err("leak_detection.ip_address_unavailable".into());
    }
    if table.is_null() {
        return Ok(false);
    }
    let mut found = false;
    // SAFETY: `table` was allocated by GetUnicastIpAddressTable and is freed below.
    unsafe {
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
        for row in rows {
            if !protected_luids.contains(&row.InterfaceLuid.Value) {
                continue;
            }
            let Some(address) = windows_sockaddr_ip(&row.Address) else {
                continue;
            };
            if address.is_loopback() || address.is_unspecified() {
                continue;
            }
            let link_local = match address {
                IpAddr::V4(v4) => v4.octets()[0] == 169 && v4.octets()[1] == 254,
                IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
            };
            if link_local {
                continue;
            }
            found = true;
            break;
        }
        FreeMibTable(table as *const core::ffi::c_void);
    }
    Ok(found)
}

#[cfg(target_os = "windows")]
fn windows_sockaddr_ip(
    address: &windows_sys::Win32::Networking::WinSock::SOCKADDR_INET,
) -> Option<IpAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpFamily {
    Ipv4,
    Ipv6,
}

impl IpFamily {
    fn carrier_target(self) -> LeakDetectionTarget {
        match self {
            Self::Ipv4 => LeakDetectionTarget::Ipv4Carrier,
            Self::Ipv6 => LeakDetectionTarget::Ipv6Carrier,
        }
    }

    fn source_target(self) -> LeakDetectionTarget {
        match self {
            Self::Ipv4 => LeakDetectionTarget::Ipv4SourceAddress,
            Self::Ipv6 => LeakDetectionTarget::Ipv6SourceAddress,
        }
    }

    fn route_target(self) -> LeakDetectionTarget {
        match self {
            Self::Ipv4 => LeakDetectionTarget::Ipv4DefaultRoute,
            Self::Ipv6 => LeakDetectionTarget::Ipv6DefaultRoute,
        }
    }

    fn controlled_target(self) -> LeakDetectionTarget {
        match self {
            Self::Ipv4 => LeakDetectionTarget::Ipv4ControlledLeakService,
            Self::Ipv6 => LeakDetectionTarget::Ipv6ControlledLeakService,
        }
    }

    fn external_target(self) -> LeakDetectionTarget {
        match self {
            Self::Ipv4 => LeakDetectionTarget::Ipv4ExternalTarget,
            Self::Ipv6 => LeakDetectionTarget::Ipv6ExternalTarget,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DnsObservation {
    mode: LeakDetectionDnsMode,
    state: LeakDetectionEvidenceState,
    source: LeakDetectionSource,
    error_code: Option<String>,
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn local_dns_observation() -> DnsObservation {
    use super::doh_dns;
    use super::recovery::{DnsRecoveryMode, RecoveryResourceState};

    let snapshot = match doh_dns::recovery_snapshot() {
        Ok(snapshot) => snapshot,
        Err(_) => {
            return DnsObservation {
                mode: LeakDetectionDnsMode::Unmanaged,
                state: LeakDetectionEvidenceState::NotTested,
                source: LeakDetectionSource::SystemResolver,
                error_code: Some("leak_detection.dns_snapshot_unavailable".into()),
            };
        }
    };

    let mode = match snapshot.mode {
        DnsRecoveryMode::Doh => LeakDetectionDnsMode::Doh,
        DnsRecoveryMode::Dot => LeakDetectionDnsMode::Dot,
        DnsRecoveryMode::SystemResolver => LeakDetectionDnsMode::SystemResolver,
        DnsRecoveryMode::Disabled | DnsRecoveryMode::Unknown => LeakDetectionDnsMode::Unmanaged,
    };
    let source = if mode == LeakDetectionDnsMode::Doh {
        LeakDetectionSource::ManagedDoh
    } else {
        LeakDetectionSource::SystemResolver
    };
    let (state, error_code) = if snapshot.insecure_fallback_detected
        || snapshot.unsecured_resolvers > 0
        || snapshot.state == RecoveryResourceState::Degraded
    {
        (
            LeakDetectionEvidenceState::Failed,
            Some("leak_detection.dns_insecure_fallback".into()),
        )
    } else if snapshot.state == RecoveryResourceState::Healthy
        && snapshot.authorized_resolvers > 0
        && mode != LeakDetectionDnsMode::Unmanaged
    {
        (LeakDetectionEvidenceState::Passed, None)
    } else if matches!(
        snapshot.state,
        RecoveryResourceState::Missing
            | RecoveryResourceState::NotConfigured
            | RecoveryResourceState::Unsupported
    ) {
        (
            LeakDetectionEvidenceState::Unsupported,
            Some("leak_detection.dns_resolver_unavailable".into()),
        )
    } else {
        (
            LeakDetectionEvidenceState::NotTested,
            Some("leak_detection.dns_behavior_not_observed".into()),
        )
    };
    DnsObservation {
        mode,
        state,
        source,
        error_code,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FamilyObservation {
    family: IpFamily,
    carrier_available: bool,
    carrier_state: LeakDetectionEvidenceState,
    carrier_error: Option<String>,
    carrier_isolation: Option<LeakDetectionIsolationAction>,
    source_state: LeakDetectionEvidenceState,
    source_error: Option<String>,
    route_state: LeakDetectionEvidenceState,
    route_error: Option<String>,
}

impl FamilyObservation {
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    fn unsupported(family: IpFamily) -> Self {
        Self {
            family,
            carrier_available: false,
            carrier_state: LeakDetectionEvidenceState::Unsupported,
            carrier_error: Some(format!(
                "leak_detection.{}_platform_unsupported",
                family.label()
            )),
            carrier_isolation: None,
            source_state: LeakDetectionEvidenceState::NotTested,
            source_error: Some("leak_detection.platform_unsupported".into()),
            route_state: LeakDetectionEvidenceState::NotTested,
            route_error: Some("leak_detection.platform_unsupported".into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IpCommandOutcome {
    Output(String),
    Unavailable,
    TimedOut,
    Failed,
}

impl IpCommandOutcome {
    fn output(&self) -> Option<&str> {
        match self {
            Self::Output(output) => Some(output),
            Self::Unavailable | Self::TimedOut | Self::Failed => None,
        }
    }

    fn error_code(&self, operation: &str) -> Option<String> {
        match self {
            Self::Output(_) => None,
            Self::Unavailable => Some(format!("leak_detection.ip_{operation}_unavailable")),
            Self::TimedOut => Some(format!("leak_detection.ip_{operation}_timeout")),
            Self::Failed => Some(format!("leak_detection.ip_{operation}_failed")),
        }
    }
}

#[cfg(target_os = "linux")]
async fn run_ip_query(args: &[&str]) -> IpCommandOutcome {
    let mut command = Command::new("ip");
    command.args(args);
    command.kill_on_drop(true);
    match timeout(LEAK_DETECTION_COMMAND_TIMEOUT, command.output()).await {
        Err(_) => IpCommandOutcome::TimedOut,
        Ok(Err(_)) => IpCommandOutcome::Unavailable,
        Ok(Ok(output)) if !output.status.success() => IpCommandOutcome::Failed,
        Ok(Ok(output)) => {
            IpCommandOutcome::Output(String::from_utf8_lossy(&output.stdout).into_owned())
        }
    }
}

#[cfg(target_os = "linux")]
fn observe_family(
    family: IpFamily,
    protected_interfaces: &[String],
    addresses: &IpCommandOutcome,
    rules: &IpCommandOutcome,
    routes: &IpCommandOutcome,
) -> FamilyObservation {
    let address_error = addresses.error_code("address");
    let route_error = routes.error_code("route");
    let rule_error = rules.error_code("rule");
    let protected: BTreeSet<&str> = protected_interfaces.iter().map(String::as_str).collect();
    let has_protected_source = addresses
        .output()
        .is_some_and(|output| has_protected_global_address(output, family, &protected));
    let route_observation = routes
        .output()
        .map(|output| parse_default_route_observation(output, &protected));
    let any_default_route = route_observation
        .as_ref()
        .is_some_and(|observation| observation.any_default_route);
    let protected_default_route = route_observation
        .as_ref()
        .is_some_and(|observation| !observation.protected_default_tables.is_empty());
    let protected_default_selected = match (
        route_observation.as_ref(),
        rules.output(),
        protected_default_route,
    ) {
        (Some(observation), Some(rule_output), true) => {
            protected_default_table_is_catch_all(rule_output, &observation.protected_default_tables)
        }
        _ => false,
    };

    let (carrier_state, carrier_error, carrier_isolation) = if has_protected_source {
        (LeakDetectionEvidenceState::Passed, None, None)
    } else if route_observation.is_some() && any_default_route {
        (
            LeakDetectionEvidenceState::Failed,
            Some(format!(
                "leak_detection.{}_carrier_outside_protected_path",
                family.label()
            )),
            None,
        )
    } else {
        let isolation = (family == IpFamily::Ipv6
            && addresses.output().is_some()
            && route_observation.is_some()
            && !any_default_route)
            .then_some(LeakDetectionIsolationAction::BlockedUnavailableIpv6);
        (
            LeakDetectionEvidenceState::Unsupported,
            address_error.clone().or_else(|| {
                Some(format!(
                    "leak_detection.{}_carrier_unavailable",
                    family.label()
                ))
            }),
            isolation,
        )
    };

    let (source_state, source_error) = if has_protected_source {
        (LeakDetectionEvidenceState::Passed, None)
    } else {
        (
            LeakDetectionEvidenceState::NotTested,
            address_error.clone().or_else(|| {
                Some(format!(
                    "leak_detection.{}_source_not_observed",
                    family.label()
                ))
            }),
        )
    };

    let has_ipv6_unreachable = family == IpFamily::Ipv6
        && rules
            .output()
            .is_some_and(has_catch_all_unreachable_rule);

    let (route_state, route_error) = if !has_protected_source {
        (
            LeakDetectionEvidenceState::NotTested,
            route_error
                .clone()
                .or_else(|| Some("leak_detection.carrier_not_available".into())),
        )
    } else if protected_default_selected || has_ipv6_unreachable {
        (LeakDetectionEvidenceState::Passed, None)
    } else if route_error.is_some() || rule_error.is_some() {
        (
            LeakDetectionEvidenceState::Unsupported,
            route_error.clone().or(rule_error.clone()),
        )
    } else if any_default_route {
        (
            LeakDetectionEvidenceState::Failed,
            Some(if protected_default_route {
                format!(
                    "leak_detection.{}_protected_route_not_selected",
                    family.label()
                )
            } else {
                format!(
                    "leak_detection.{}_default_route_outside_protected_path",
                    family.label()
                )
            }),
        )
    } else {
        (
            LeakDetectionEvidenceState::Unsupported,
            Some(format!(
                "leak_detection.{}_default_route_unavailable",
                family.label()
            )),
        )
    };

    FamilyObservation {
        family,
        carrier_available: has_protected_source,
        carrier_state,
        carrier_error,
        carrier_isolation,
        source_state,
        source_error,
        route_state,
        route_error,
    }
}

#[cfg(target_os = "linux")]
fn has_protected_global_address(
    output: &str,
    family: IpFamily,
    protected_interfaces: &BTreeSet<&str>,
) -> bool {
    output.lines().any(|line| {
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        let Some(interface) = tokens
            .get(1)
            .and_then(|token| token.strip_suffix(':').or(Some(*token)))
            .and_then(|token| token.split('@').next())
        else {
            return false;
        };
        if !protected_interfaces.contains(interface) {
            return false;
        }
        let family_token = match family {
            IpFamily::Ipv4 => "inet",
            IpFamily::Ipv6 => "inet6",
        };
        let Some(index) = tokens.iter().position(|token| *token == family_token) else {
            return false;
        };
        let Some(address) = tokens
            .get(index + 1)
            .and_then(|value| value.split('/').next())
            .and_then(|value| value.parse::<IpAddr>().ok())
        else {
            return false;
        };
        if address.is_loopback() || address.is_unspecified() {
            return false;
        }
        let scoped_link_local = tokens.windows(2).any(|pair| pair == ["scope", "link"]);
        !scoped_link_local
    })
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct DefaultRouteObservation {
    any_default_route: bool,
    protected_default_tables: BTreeSet<String>,
}

#[cfg(target_os = "linux")]
fn parse_default_route_observation(
    output: &str,
    protected_interfaces: &BTreeSet<&str>,
) -> DefaultRouteObservation {
    let mut observation = DefaultRouteObservation::default();
    for tokens in output
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
    {
        if tokens.first() != Some(&"default") {
            continue;
        }
        observation.any_default_route = true;
        let Some(device) = tokens
            .windows(2)
            .find(|pair| pair[0] == "dev")
            .map(|pair| pair[1])
        else {
            continue;
        };
        if !protected_interfaces.contains(device) {
            continue;
        }
        let table = tokens
            .windows(2)
            .find(|pair| pair[0] == "table")
            .map(|pair| pair[1])
            .unwrap_or("254");
        observation
            .protected_default_tables
            .insert(table.to_string());
    }
    observation
}

#[cfg(target_os = "linux")]
fn is_unconstrained_from_all(tokens: &[&str]) -> bool {
    tokens.windows(2).any(|pair| pair == ["from", "all"])
        && !tokens.iter().any(|token| {
            matches!(
                *token,
                "to" | "fwmark" | "iif" | "oif" | "uidrange" | "sport" | "dport" | "ipproto"
            )
        })
}

#[cfg(target_os = "linux")]
fn has_catch_all_unreachable_rule(rule_output: &str) -> bool {
    for line in rule_output.lines() {
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        if !is_unconstrained_from_all(&tokens) {
            continue;
        }
        // An unconstrained `lookup main` before `unreachable` would leak.
        if tokens
            .windows(2)
            .any(|pair| (pair[0] == "lookup" || pair[0] == "table") && pair[1] == "main")
        {
            return false;
        }
        if tokens.iter().any(|t| *t == "unreachable" || *t == "blackhole" || *t == "prohibit") {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn protected_default_table_is_catch_all(
    rule_output: &str,
    protected_tables: &BTreeSet<String>,
) -> bool {
    for line in rule_output.lines() {
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        if !is_unconstrained_from_all(&tokens) {
            continue;
        }
        let table = tokens
            .windows(2)
            .find(|pair| pair[0] == "lookup" || pair[0] == "table")
            .map(|pair| pair[1]);
        let Some(table) = table else {
            continue;
        };
        // If an unconstrained `from all lookup main` appears at higher priority
        // than the protected table, traffic escapes before reaching the tunnel.
        if table == "main" {
            return false;
        }
        if protected_tables.contains(table) {
            return true;
        }
    }
    false
}

async fn run_probes(
    probes: &(dyn LeakDetectionProbeRunner + '_),
    targets: &[LeakDetectionTarget],
    observed_at_unix_ms: u64,
) -> BTreeMap<LeakDetectionTarget, LeakProbeOutcome> {
    let results = futures::future::join_all(targets.iter().copied().map(|target| async move {
        let outcome = match timeout(
            LEAK_DETECTION_PROBE_TIMEOUT,
            probes.probe(target, observed_at_unix_ms),
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(_) => LeakProbeOutcome::not_tested("leak_detection.probe_timeout"),
        };
        (target, normalize_probe_outcome(outcome))
    }))
    .await;
    results.into_iter().collect()
}

fn normalize_probe_outcome(mut outcome: LeakProbeOutcome) -> LeakProbeOutcome {
    if outcome.state == LeakDetectionEvidenceState::Failed && outcome.error_code.is_none() {
        outcome.error_code = Some("leak_detection.probe_failed".into());
    }
    outcome
}

#[allow(clippy::too_many_arguments)]
async fn build_snapshot(
    platform: LeakDetectionPlatform,
    context: LeakDetectionContext,
    observed_at_unix_ms: u64,
    dns: DnsObservation,
    v4: FamilyObservation,
    v6: FamilyObservation,
    probes: &(dyn LeakDetectionProbeRunner + '_),
) -> LeakDetectionSnapshot {
    let mut probe_targets = vec![LeakDetectionTarget::BrowserApplicationDns];
    if v4.carrier_available {
        probe_targets.push(v4.family.controlled_target());
        probe_targets.push(v4.family.external_target());
    }
    if v6.carrier_available {
        probe_targets.push(v6.family.controlled_target());
        probe_targets.push(v6.family.external_target());
    }
    let outcomes = run_probes(probes, &probe_targets, observed_at_unix_ms).await;
    build_snapshot_with_probe_outcomes(
        platform,
        context,
        observed_at_unix_ms,
        dns,
        v4,
        v6,
        &outcomes,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_snapshot_with_probe_outcomes(
    platform: LeakDetectionPlatform,
    context: LeakDetectionContext,
    observed_at_unix_ms: u64,
    dns: DnsObservation,
    v4: FamilyObservation,
    v6: FamilyObservation,
    probe_outcomes: &BTreeMap<LeakDetectionTarget, LeakProbeOutcome>,
) -> LeakDetectionSnapshot {
    let observed_at_unix_ms = observed_at_unix_ms.max(1);
    let mut evidence = vec![
        LeakDetectionEvidence {
            target: LeakDetectionTarget::DnsResolver,
            state: dns.state,
            source: dns.source,
            observed_at_unix_ms,
            duration_ms: 0,
            error_code: dns.error_code,
            isolation_action: None,
        },
        probe_evidence(
            LeakDetectionTarget::BrowserApplicationDns,
            LeakDetectionSource::ApplicationBehaviorProbe,
            observed_at_unix_ms,
            probe_outcomes,
        ),
    ];
    evidence.extend(family_evidence(&v4, observed_at_unix_ms, probe_outcomes));
    evidence.extend(family_evidence(&v6, observed_at_unix_ms, probe_outcomes));
    LeakDetectionSnapshot {
        generated_at_unix_ms: observed_at_unix_ms,
        environment: LeakDetectionEnvironment {
            platform,
            dns_mode: dns.mode,
            protected_path_active: context.protected_path_active,
            ipv4_carrier_available: v4.carrier_available,
            ipv6_carrier_available: v6.carrier_available,
        },
        evidence,
        ..LeakDetectionSnapshot::default()
    }
}

fn family_evidence(
    observation: &FamilyObservation,
    observed_at_unix_ms: u64,
    probe_outcomes: &BTreeMap<LeakDetectionTarget, LeakProbeOutcome>,
) -> Vec<LeakDetectionEvidence> {
    let family = observation.family;
    let mut evidence = vec![
        LeakDetectionEvidence {
            target: family.carrier_target(),
            state: observation.carrier_state,
            source: LeakDetectionSource::LinkCapability,
            observed_at_unix_ms,
            duration_ms: 0,
            error_code: observation.carrier_error.clone(),
            isolation_action: observation.carrier_isolation,
        },
        LeakDetectionEvidence {
            target: family.source_target(),
            state: observation.source_state,
            source: LeakDetectionSource::LocalRoutingTable,
            observed_at_unix_ms,
            duration_ms: 0,
            error_code: observation.source_error.clone(),
            isolation_action: None,
        },
        LeakDetectionEvidence {
            target: family.route_target(),
            state: observation.route_state,
            source: LeakDetectionSource::LocalRoutingTable,
            observed_at_unix_ms,
            duration_ms: 0,
            error_code: observation.route_error.clone(),
            isolation_action: None,
        },
    ];
    for (target, source) in [
        (
            family.controlled_target(),
            LeakDetectionSource::ControlledProbe,
        ),
        (
            family.external_target(),
            LeakDetectionSource::ExternalReachabilityProbe,
        ),
    ] {
        if observation.carrier_available {
            evidence.push(probe_evidence(
                target,
                source,
                observed_at_unix_ms,
                probe_outcomes,
            ));
        } else {
            evidence.push(LeakDetectionEvidence {
                target,
                state: LeakDetectionEvidenceState::NotTested,
                source,
                observed_at_unix_ms,
                duration_ms: 0,
                error_code: Some("leak_detection.probe_not_applicable".into()),
                isolation_action: None,
            });
        }
    }
    evidence
}

fn probe_evidence(
    target: LeakDetectionTarget,
    source: LeakDetectionSource,
    observed_at_unix_ms: u64,
    probe_outcomes: &BTreeMap<LeakDetectionTarget, LeakProbeOutcome>,
) -> LeakDetectionEvidence {
    let outcome = probe_outcomes
        .get(&target)
        .cloned()
        .unwrap_or_else(|| LeakProbeOutcome::not_tested("leak_detection.probe_not_executed"));
    LeakDetectionEvidence {
        target,
        state: outcome.state,
        source,
        observed_at_unix_ms,
        duration_ms: outcome.duration_ms,
        error_code: outcome.error_code,
        isolation_action: None,
    }
}

fn valid_interface_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || matches!(trimmed, "." | "..") {
        return false;
    }
    #[cfg(target_os = "windows")]
    {
        trimmed.len() <= 256 && !trimmed.chars().any(char::is_control)
    }
    #[cfg(not(target_os = "windows"))]
    {
        trimmed.len() <= 15
            && trimmed
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    }
}
