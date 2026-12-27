//! Embedded zero-dependency GeoIPv4 lookup table built from official RIR
//! delegation records (APNIC, RIPE, ARIN, LACNIC, AFRINIC).
//!
//! Each record is 10 bytes big-endian:
//! `[start_u32: 4B][end_u32: 4B][iso2_ascii: 2B]`, sorted and merged.

use ipnet::Ipv4Net;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

const GEOIP_V4_DATA: &[u8] = include_bytes!("../assets/geoip_v4.bin");
const RECORD_LEN: usize = 10;

#[inline]
fn record_count() -> usize {
    GEOIP_V4_DATA.len() / RECORD_LEN
}

#[inline]
fn read_record(index: usize) -> (u32, u32, &'static str) {
    let base = index * RECORD_LEN;
    let start = u32::from_be_bytes([
        GEOIP_V4_DATA[base],
        GEOIP_V4_DATA[base + 1],
        GEOIP_V4_DATA[base + 2],
        GEOIP_V4_DATA[base + 3],
    ]);
    let end = u32::from_be_bytes([
        GEOIP_V4_DATA[base + 4],
        GEOIP_V4_DATA[base + 5],
        GEOIP_V4_DATA[base + 6],
        GEOIP_V4_DATA[base + 7],
    ]);
    let cc = std::str::from_utf8(&GEOIP_V4_DATA[base + 8..base + 10]).unwrap_or("");
    (start, end, cc)
}

/// Look up the ISO 3166-1 alpha-2 country/region code (e.g. `"HK"`, `"CN"`, `"US"`)
/// for a public IPv4 address using O(log N) binary search over the embedded table.
pub fn lookup_ipv4_country(ip: Ipv4Addr) -> Option<&'static str> {
    if !is_global_ipv4(ip) {
        return None;
    }
    let target = u32::from(ip);
    let mut lo = 0usize;
    let mut hi = record_count();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let (start, end, cc) = read_record(mid);
        if target < start {
            hi = mid;
        } else if target > end {
            lo = mid + 1;
        } else if cc.len() == 2 {
            return Some(cc);
        } else {
            return None;
        }
    }
    None
}

/// Look up the country/region code from a list of peer endpoint strings
/// (e.g. `["127.0.0.1:34551", "10.7.53.243:34551", "101.36.116.21:34551"]`).
pub fn lookup_endpoints_country<'a>(
    endpoints: impl IntoIterator<Item = &'a str>,
) -> Option<&'static str> {
    for raw in endpoints {
        let ip = raw
            .parse::<SocketAddr>()
            .map(|addr| addr.ip())
            .ok()
            .or_else(|| raw.parse::<IpAddr>().ok());
        if let Some(IpAddr::V4(v4)) = ip {
            if let Some(cc) = lookup_ipv4_country(v4) {
                return Some(cc);
            }
        }
    }
    None
}

/// Returns `true` if the given IPv4 address belongs to mainland China (`CN`)
/// according to the embedded RIR GeoIP database.
pub fn is_mainland_china_ipv4(ip: Ipv4Addr) -> bool {
    lookup_ipv4_country(ip) == Some("CN")
}

/// Expand all `CN` IPv4 ranges in the embedded GeoIP database into minimal
/// aligned CIDR blocks for kernel FIB / routing table installation.
pub fn mainland_china_ipv4_cidrs() -> Vec<Ipv4Net> {
    let total = record_count();
    let mut out = Vec::with_capacity(6144);
    for i in 0..total {
        let (mut start, end, cc) = read_record(i);
        if cc != "CN" {
            continue;
        }
        while start <= end {
            let max_align = if start == 0 {
                32
            } else {
                start.trailing_zeros()
            };
            let remaining = (u64::from(end) - u64::from(start)) + 1;
            let max_size = 63 - remaining.leading_zeros();
            let host_bits = max_align.min(max_size) as u8;
            let prefix_len = 32 - host_bits;
            if let Ok(net) = Ipv4Net::new(Ipv4Addr::from(start), prefix_len) {
                out.push(net);
            }
            let step = 1u64 << host_bits;
            let next = u64::from(start) + step;
            if next > u64::from(u32::MAX) {
                break;
            }
            start = next as u32;
        }
    }
    out
}

#[inline]
fn is_global_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_documentation()
        || (a == 100 && (64..=127).contains(&b))
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240)
}
