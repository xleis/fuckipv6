//! IP packet validation at the host boundary.
//!
//! The host hands whole IP packets across the ABI. Rust never re-assembles a
//! stream, so a malformed length or an unknown version has to be rejected here
//! instead of being queued into the data plane, where it would surface as a
//! confusing node-level failure much later.

use crate::error::Fv6Status;

/// IP version carried by a validated packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpVersion {
    V4,
    V6,
}

impl IpVersion {
    /// Version number as it appears in the first nibble of the header.
    pub fn as_i32(self) -> i32 {
        match self {
            IpVersion::V4 => 4,
            IpVersion::V6 => 6,
        }
    }
}

const IPV4_MIN_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;

/// Validates one whole IP packet against the device MTU.
///
/// A packet must be a single IPv4 or IPv6 datagram whose header length agrees
/// with the buffer, and it must not exceed the MTU the host configured.
pub fn validate(packet: &[u8], mtu: u16) -> Result<IpVersion, Fv6Status> {
    if packet.is_empty() || packet.len() > mtu as usize {
        return Err(Fv6Status::InvalidPacket);
    }
    match packet[0] >> 4 {
        4 => {
            if packet.len() < IPV4_MIN_HEADER {
                return Err(Fv6Status::InvalidPacket);
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            if header_len < IPV4_MIN_HEADER || header_len > packet.len() {
                return Err(Fv6Status::InvalidPacket);
            }
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if total_len != packet.len() {
                return Err(Fv6Status::InvalidPacket);
            }
            Ok(IpVersion::V4)
        }
        6 => {
            if packet.len() < IPV6_HEADER {
                return Err(Fv6Status::InvalidPacket);
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            // Jumbograms (payload length 0) need a hop-by-hop option this
            // host never generates, so they are rejected as unsupported.
            if payload_len == 0 || IPV6_HEADER + payload_len != packet.len() {
                return Err(Fv6Status::InvalidPacket);
            }
            Ok(IpVersion::V6)
        }
        _ => Err(Fv6Status::InvalidPacket),
    }
}
