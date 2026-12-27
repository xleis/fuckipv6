use std::net::{IpAddr, Ipv4Addr};

use super::checksum::{checksum, fold16};
use super::{IpPacket, ParseError};

pub const HEADER_LEN: usize = 20;
const FRAGMENT_BITS: u16 = 0x3FFF;
const DF: u16 = 0x4000;
const MF: u16 = 0x2000;

pub fn parse(pkt: &[u8]) -> Result<IpPacket, ParseError> {
    parse_prefix(pkt, pkt.len())
}

/// Parse a complete IPv4 header while payload bytes remain in separate device segments.
pub fn parse_prefix(pkt: &[u8], packet_len: usize) -> Result<IpPacket, ParseError> {
    if pkt.len() < HEADER_LEN || pkt[0] >> 4 != 4 {
        return Err(ParseError::Malformed);
    }
    let ihl = usize::from(pkt[0] & 0x0F) * 4;
    let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if ihl < HEADER_LEN || pkt.len() < ihl || total < ihl || total > packet_len {
        return Err(ParseError::Malformed);
    }
    let valid = if ihl == HEADER_LEN {
        let words = pkt.first_chunk::<HEADER_LEN>().unwrap().as_chunks::<4>().0;
        fold16(
            words
                .iter()
                .map(|&w| u64::from(u32::from_be_bytes(w)))
                .sum(),
        ) == u16::MAX
    } else {
        checksum(&pkt[..ihl]) == 0
    };
    if !valid {
        return Err(ParseError::Checksum);
    }
    if u16::from_be_bytes([pkt[6], pkt[7]]) & FRAGMENT_BITS != 0 {
        return Err(ParseError::Fragment);
    }
    Ok(IpPacket {
        src: IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
        dst: IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
        dscp: pkt[1] >> 2,
        proto: pkt[9],
        hop_limit: pkt[8],
        payload: ihl..total,
    })
}

pub fn emit(
    buf: &mut [u8],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    payload_len: usize,
) -> Option<usize> {
    emit_raw(buf, src, dst, proto, payload_len, 0, DF)
}

/// Like [`emit`] without DF, for datagrams the sender may fragment: `offset` is in bytes (a
/// multiple of 8) and `more` sets MF. `id` must be unique per (src, dst, proto) while in flight.
pub(crate) fn emit_fragment(
    buf: &mut [u8],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    payload_len: usize,
    (id, offset, more): (u16, usize, bool),
) -> Option<usize> {
    let field =
        u16::try_from(offset / 8).ok().filter(|f| *f <= 0x1FFF)? | if more { MF } else { 0 };
    emit_raw(buf, src, dst, proto, payload_len, id, field)
}

fn emit_raw(
    buf: &mut [u8],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    payload_len: usize,
    id: u16,
    frag_field: u16,
) -> Option<usize> {
    let total = u16::try_from(HEADER_LEN.checked_add(payload_len)?).ok()?;
    let h = buf.get_mut(..HEADER_LEN)?;
    h[0] = 0x45;
    h[1] = 0;
    h[2..4].copy_from_slice(&total.to_be_bytes());
    h[4..6].copy_from_slice(&id.to_be_bytes());
    h[6..8].copy_from_slice(&frag_field.to_be_bytes());
    h[8] = 64;
    h[9] = proto;
    h[12..16].copy_from_slice(&src.octets());
    h[16..20].copy_from_slice(&dst.octets());
    let ck = !fold16(
        0x4500
            + u64::from(total)
            + u64::from(id)
            + u64::from(frag_field)
            + u64::from(u16::from_be_bytes([64, proto]))
            + u64::from(u32::from(src))
            + u64::from(u32::from(dst)),
    );
    h[10..12].copy_from_slice(&ck.to_be_bytes());
    Some(HEADER_LEN)
}

