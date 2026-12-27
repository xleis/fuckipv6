use std::net::{IpAddr, SocketAddr};
use std::ops::Range;

use super::checksum::Checksum;
use super::{PROTO_UDP, ParseError, emit_ip_header};

const HEADER_LEN: usize = 8;

pub fn parse(dgram: &[u8]) -> Result<(u16, u16, Range<usize>), ParseError> {
    parse_prefix(dgram, dgram.len())
}

/// Parse the UDP header without requiring contiguous payload storage.
pub fn parse_prefix(
    dgram: &[u8],
    datagram_len: usize,
) -> Result<(u16, u16, Range<usize>), ParseError> {
    if dgram.len() < HEADER_LEN {
        return Err(ParseError::Malformed);
    }
    let len = usize::from(u16::from_be_bytes([dgram[4], dgram[5]]));
    if len < HEADER_LEN || len > datagram_len {
        return Err(ParseError::Malformed);
    }
    Ok((
        u16::from_be_bytes([dgram[0], dgram[1]]),
        u16::from_be_bytes([dgram[2], dgram[3]]),
        HEADER_LEN..len,
    ))
}

pub fn verify_checksum(src: IpAddr, dst: IpAddr, dgram: &[u8]) -> bool {
    if src.is_ipv4() != dst.is_ipv4() {
        return false;
    }
    let Ok((_, _, payload)) = parse(dgram) else {
        return false;
    };
    if dgram[6] == 0 && dgram[7] == 0 {
        return src.is_ipv4();
    }
    let mut c = Checksum::pseudo(src, dst, PROTO_UDP, payload.end);
    c.add(&dgram[..payload.end]);
    c.finish() == 0
}

pub fn emit_packet(
    out: &mut [u8],
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
) -> Option<usize> {
    let len = HEADER_LEN.checked_add(payload.len())?;
    let iplen = emit_ip_header(out, src.ip(), dst.ip(), PROTO_UDP, len)?;
    emit_datagram(out.get_mut(iplen..)?, src, dst, payload)?;
    Some(iplen + len)
}

/// Writes the UDP header, payload and checksum (no IP header); returns the datagram length.
pub(crate) fn emit_datagram(
    out: &mut [u8],
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
) -> Option<usize> {
    let len = HEADER_LEN.checked_add(payload.len())?;
    let wire_len = u16::try_from(len).ok()?;
    let dgram = out.get_mut(..len)?;
    dgram[..2].copy_from_slice(&src.port().to_be_bytes());
    dgram[2..4].copy_from_slice(&dst.port().to_be_bytes());
    dgram[4..6].copy_from_slice(&wire_len.to_be_bytes());
    dgram[6..8].fill(0);
    let mut c = Checksum::pseudo(src.ip(), dst.ip(), PROTO_UDP, len);
    let (header, data) = dgram.split_at_mut(HEADER_LEN);
    c.add(header);
    c.copy_add(data, payload);
    let sum = match c.finish() {
        0 => 0xFFFF,
        sum => sum,
    };
    header[6..8].copy_from_slice(&sum.to_be_bytes());
    Some(len)
}

/// Like [`emit_datagram`] for a USO packet: the payload is copied without being summed and the
/// checksum field holds the uncomplemented pseudo-header sum over the whole UDP length
/// (`CHECKSUM_PARTIAL`, field at UDP offset 6).
pub(crate) fn emit_datagram_partial(
    out: &mut [u8],
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
) -> Option<usize> {
    partial_payload(out, src, dst, payload.len())?.copy_from_slice(payload);
    Some(HEADER_LEN + payload.len())
}

pub(crate) fn partial_payload(
    out: &mut [u8],
    src: SocketAddr,
    dst: SocketAddr,
    bytes: usize,
) -> Option<&mut [u8]> {
    let len = HEADER_LEN.checked_add(bytes)?;
    let wire_len = u16::try_from(len).ok()?;
    let dgram = out.get_mut(..len)?;
    dgram[..2].copy_from_slice(&src.port().to_be_bytes());
    dgram[2..4].copy_from_slice(&dst.port().to_be_bytes());
    dgram[4..6].copy_from_slice(&wire_len.to_be_bytes());
    let seed = Checksum::pseudo(src.ip(), dst.ip(), PROTO_UDP, len).fold();
    dgram[6..8].copy_from_slice(&seed.to_be_bytes());
    Some(&mut dgram[HEADER_LEN..])
}
