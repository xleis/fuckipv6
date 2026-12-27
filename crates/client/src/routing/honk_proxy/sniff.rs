//! TLS SNI and HTTP Host sniffer adapted from `daeuniverse/honk` (`honk-core/src/sniffing.rs`).
//!
//! Extracts the target hostname from the initial bytes of a TCP stream so the
//! Exit Node can resolve and dial the real domain directly (immune to local DNS
//! pollution or upstream Fake-IP).

use std::net::IpAddr;

/// Maximum bytes inspected when sniffing TLS ClientHello or HTTP headers.
pub const MAX_SNIFF_BYTES: usize = 4096;

/// Extract a valid domain name from TLS ClientHello SNI or HTTP Host header.
/// Returns `None` if bytes are incomplete, unrecognized, or contain an IP literal.
pub fn sniff_domain(data: &[u8]) -> Option<String> {
    let data = &data[..data.len().min(MAX_SNIFF_BYTES)];
    let host = parse_tls_sni(data).or_else(|| parse_http_host(data))?;
    normalize_domain(&host)
}

/// Returns how many bytes are needed before sniffing can give a definitive answer.
pub fn sniff_required_len(data: &[u8]) -> usize {
    if data.is_empty() {
        return 5;
    }
    // TLS Handshake record (0x16)
    if data[0] == 0x16 {
        if data.len() < 5 {
            return 5;
        }
        let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
        return (5 + record_len).min(MAX_SNIFF_BYTES);
    }
    // HTTP request prefix
    if is_http_request_prefix(data) {
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            return end + 4;
        }
        return MAX_SNIFF_BYTES;
    }
    // Not TLS or HTTP; no need to wait further.
    data.len()
}

fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Parse TLS ClientHello SNI extension (RFC 6066).
fn parse_tls_sni(data: &[u8]) -> Option<String> {
    if data.len() < 5 || data[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let record = data.get(5..5 + record_len.min(data.len().saturating_sub(5)))?;
    // Handshake: msg_type(1) + len(3) + version(2) + random(32)
    if record.len() < 38 || record[0] != 0x01 {
        return None;
    }
    let mut pos = 38;
    // Session ID
    let sid_len = *record.get(pos)? as usize;
    pos = pos.checked_add(1 + sid_len)?;
    // Cipher Suites
    let cs_len = u16::from_be_bytes([*record.get(pos)?, *record.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2 + cs_len)?;
    // Compression Methods
    let cm_len = *record.get(pos)? as usize;
    pos = pos.checked_add(1 + cm_len)?;
    // Extensions length
    if pos + 2 > record.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([*record.get(pos)?, *record.get(pos + 1)?]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(record.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([record[pos], record[pos + 1]]);
        let ext_len = u16::from_be_bytes([record[pos + 2], record[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            let ext = &record[pos..pos + ext_len];
            if ext.len() < 5 {
                return None;
            }
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            let list = ext.get(2..2 + list_len.min(ext.len().saturating_sub(2)))?;
            let mut i = 0;
            while i + 3 <= list.len() {
                let name_type = list[i];
                let name_len = u16::from_be_bytes([list[i + 1], list[i + 2]]) as usize;
                i += 3;
                if i + name_len > list.len() {
                    break;
                }
                if name_type == 0x00 {
                    return std::str::from_utf8(&list[i..i + name_len])
                        .ok()
                        .map(|s| s.to_string());
                }
                i += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

fn is_http_request_prefix(data: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    METHODS.iter().any(|m| {
        let len = data.len().min(m.len());
        &data[..len] == &m[..len]
    })
}

fn parse_http_host(data: &[u8]) -> Option<String> {
    if !is_http_request_prefix(data) {
        return None;
    }
    let text = std::str::from_utf8(data).ok()?;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("host") {
                let val = value.trim();
                // Strip optional :port (ignore IPv6 bracketed literals)
                if val.starts_with('[') {
                    return None;
                }
                let host = val.split(':').next().unwrap_or(val).trim();
                if !host.is_empty() {
                    return Some(host.to_string());
                }
            }
        }
    }
    None
}
