use std::net::{IpAddr, Ipv4Addr};
use std::ops::Range;

use super::checksum::{Checksum, checksum};
use super::{PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, ParseError, emit_ip_header, ipv6};

pub(crate) const HEADER_LEN: usize = 8;
const MAX_QUOTE_LEN: usize = 64;

/// Metadata actually retained from fragment zero, not a validated complete transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quote {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    pub ports: Option<(u16, u16)>,
}

/// Decode retained fragment-zero bytes with the ICMP error suppression rules.
pub fn quote_metadata(packet: &[u8]) -> Option<Quote> {
    crate::icmp_out::quote_metadata(packet)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IcmpKind {
    PacketTooBig { mtu: u32 },
    Unreachable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IcmpError {
    pub kind: IcmpKind,
    /// Embedded original packet relative to the ICMP message, not its enclosing IP packet.
    pub quoted: Range<usize>,
}

pub fn parse(src: IpAddr, dst: IpAddr, msg: &[u8]) -> Result<Option<IcmpError>, ParseError> {
    if msg.len() < HEADER_LEN || src.is_ipv4() != dst.is_ipv4() {
        return Err(ParseError::Malformed);
    }
    let sum = if src.is_ipv4() {
        checksum(msg)
    } else {
        let mut c = Checksum::pseudo(src, dst, PROTO_ICMPV6, msg.len());
        c.add(msg);
        c.finish()
    };
    if sum != 0 {
        return Err(ParseError::Checksum);
    }
    let kind = match (src.is_ipv4(), msg[0], msg[1]) {
        (true, 3, 4) => IcmpKind::PacketTooBig {
            mtu: u32::from(u16::from_be_bytes([msg[6], msg[7]])),
        },
        (true, 3, _) | (false, 1, _) => IcmpKind::Unreachable,
        (false, 2, _) => IcmpKind::PacketTooBig {
            mtu: u32::from_be_bytes([msg[4], msg[5], msg[6], msg[7]]),
        },
        _ => return Ok(None),
    };
    Ok(Some(IcmpError {
        kind,
        quoted: HEADER_LEN..msg.len(),
    }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quoted {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub src_port: u16,
    pub dst_port: u16,
    /// TCP sequence, present only if at least eight TCP bytes were quoted.
    pub seq: Option<u32>,
}

/// Best-effort decoding of a quote, which may end well before the original packet length.
pub fn parse_quoted(pkt: &[u8]) -> Option<Quoted> {
    let (src, dst, proto, off) = match pkt.first()? >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = usize::from(pkt[0] & 0x0F) * 4;
            if ihl < 20 || ihl > pkt.len() || u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1FFF != 0 {
                return None;
            }
            (
                IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
                IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
                pkt[9],
                ihl,
            )
        }
        6 => {
            if pkt.len() < ipv6::HEADER_LEN {
                return None;
            }
            let (off, proto) =
                ipv6::skip_ext_headers(pkt, ipv6::HEADER_LEN, pkt.len(), pkt[6]).ok()?;
            let (src, dst) = ipv6::addrs(pkt);
            (IpAddr::V6(src), IpAddr::V6(dst), proto, off)
        }
        _ => return None,
    };
    if proto != PROTO_TCP && proto != PROTO_UDP {
        return None;
    }
    let transport = pkt.get(off..)?;
    if transport.len() < 4 {
        return None;
    }
    Some(Quoted {
        src,
        dst,
        proto,
        src_port: u16::from_be_bytes([transport[0], transport[1]]),
        dst_port: u16::from_be_bytes([transport[2], transport[3]]),
        seq: if proto == PROTO_TCP && transport.len() >= 8 {
            Some(u32::from_be_bytes([
                transport[4],
                transport[5],
                transport[6],
                transport[7],
            ]))
        } else {
            None
        },
    })
}

/// Creates PTB packets for tests and peers; quotes at most 64 bytes, with IPv4 MTUs limited to u16.
pub fn emit_packet_too_big(
    out: &mut [u8],
    src: IpAddr,
    dst: IpAddr,
    mtu: u32,
    original: &[u8],
) -> Option<usize> {
    let mtu_bytes = if src.is_ipv4() {
        let mtu = u16::try_from(mtu).ok()?;
        let [hi, lo] = mtu.to_be_bytes();
        [0, 0, hi, lo]
    } else {
        mtu.to_be_bytes()
    };
    let quote = &original[..original.len().min(MAX_QUOTE_LEN)];
    let kind = if src.is_ipv4() { (3, 4) } else { (2, 0) };
    emit_error(out, src, dst, kind, mtu_bytes, quote)
}

/// Writes an ICMP/ICMPv6 error of `ty`/`code` (`rest` is the 4-byte field after the checksum)
/// quoting `quote` verbatim; the caller bounds the quote.
pub(crate) fn emit_error(
    out: &mut [u8],
    src: IpAddr,
    dst: IpAddr,
    kind: (u8, u8),
    rest: [u8; 4],
    quote: &[u8],
) -> Option<usize> {
    let header = emit_error_parts::<true>(out, src, dst, kind, rest, quote)?;
    Some(header + quote.len())
}

/// Writes only the IP and ICMP headers, with a checksum over the borrowed quote.
pub(crate) fn emit_error_header(
    out: &mut [u8],
    src: IpAddr,
    dst: IpAddr,
    kind: (u8, u8),
    rest: [u8; 4],
    quote: &[u8],
) -> Option<usize> {
    emit_error_parts::<false>(out, src, dst, kind, rest, quote)
}

fn emit_error_parts<const COPY_QUOTE: bool>(
    out: &mut [u8],
    src: IpAddr,
    dst: IpAddr,
    (ty, code): (u8, u8),
    rest: [u8; 4],
    quote: &[u8],
) -> Option<usize> {
    let len = HEADER_LEN + quote.len();
    let proto = if src.is_ipv4() {
        PROTO_ICMP
    } else {
        PROTO_ICMPV6
    };
    let iplen = emit_ip_header(out, src, dst, proto, len)?;
    let header_len = iplen + HEADER_LEN;
    let total = if COPY_QUOTE { iplen + len } else { header_len };
    let (header, body) = out.get_mut(iplen..total)?.split_at_mut(HEADER_LEN);
    header[0..4].copy_from_slice(&[ty, code, 0, 0]);
    header[4..8].copy_from_slice(&rest);
    let mut c = if src.is_ipv4() {
        Checksum::new()
    } else {
        Checksum::pseudo(src, dst, PROTO_ICMPV6, len)
    };
    c.add(header);
    if COPY_QUOTE {
        c.copy_add(body, quote);
    } else {
        c.add(quote);
    }
    header[2..4].copy_from_slice(&c.finish().to_be_bytes());
    Some(header_len)
}

