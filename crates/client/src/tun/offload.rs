//! Linux virtio-net framing. Each TCP or UDP segment crosses the tunnel as a
//! standalone, checksummed IP packet.

use std::io;

pub(super) const VNET_LEN: usize = 10;
const NEEDS_CSUM: u8 = 1;
const TCPV4: u8 = 1;
const TCPV6: u8 = 4;
const UDP_L4: u8 = 5;
const MAX_UDP_SEGMENTS: usize = 64;
const GSO_ECN: u8 = 0x80;
const FIN: u8 = 1;
const PSH: u8 = 8;
const ACK: u8 = 16;
const CWR: u8 = 128;
const MAX_FRAME: usize = 65_535;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Segment {
    start: usize,
    end: usize,
    v6: bool,
    udp: bool,
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

fn set_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn sum(bytes: &[u8]) -> u32 {
    let mut words = bytes.chunks_exact(2);
    // Independent accumulators keep the checksum loop amenable to vectorization.
    let total = words
        .by_ref()
        .map(|word| u16_at(word, 0) as u32)
        .sum::<u32>();
    total
        + words
            .remainder()
            .first()
            .map_or(0, |byte| u32::from(*byte) << 8)
}

fn fold(mut total: u32) -> u16 {
    while total > 0xffff {
        total = (total & 0xffff) + (total >> 16);
    }
    total as u16
}

impl Segment {
    fn tcp(packet: &[u8], start: usize, v6: bool) -> Option<Self> {
        let tcp = packet.get(start..)?.get(..20)?;
        let length = usize::from(tcp[12] >> 4) * 4;
        (length >= 20 && start + length <= packet.len()).then_some(Self {
            start,
            end: start + length,
            v6,
            udp: false,
        })
    }

    fn udp(packet: &[u8], start: usize, v6: bool) -> Option<Self> {
        let end = start + 8;
        (end <= packet.len()).then_some(Self {
            start,
            end,
            v6,
            udp: true,
        })
    }

    fn checksum_offset(self) -> usize {
        if self.udp {
            6
        } else {
            16
        }
    }

    fn gso_kind(self) -> u8 {
        if self.udp {
            UDP_L4
        } else if self.v6 {
            TCPV6
        } else {
            TCPV4
        }
    }

    fn pseudo_sum(self, packet: &[u8]) -> u32 {
        let addresses = if self.v6 {
            &packet[8..40]
        } else {
            &packet[12..20]
        };
        let protocol = if self.udp { 17 } else { 6 };
        sum(addresses) + protocol + (packet.len() - self.start) as u32
    }

    fn set_ip_length(self, packet: &mut [u8]) {
        let len = packet.len();
        if self.udp {
            set_u16(packet, self.start + 4, (len - self.start) as u16);
        }
        if self.v6 {
            set_u16(packet, 4, (len - 40) as u16);
        } else {
            set_u16(packet, 2, len as u16);
            set_u16(packet, 10, 0);
            let check = !fold(sum(&packet[..self.start]));
            set_u16(packet, 10, check);
        }
    }

    fn sequence(self, packet: &[u8]) -> u32 {
        u32::from_be_bytes(packet[self.start + 4..self.start + 8].try_into().unwrap())
    }
}

#[derive(Default)]
pub(super) struct ReadFrame {
    bytes: Vec<u8>,
    len: usize,
    offset: usize,
    gso: Option<(Segment, usize)>,
}

impl ReadFrame {
    pub(super) fn buffer(&mut self) -> &mut [u8] {
        self.bytes.resize(VNET_LEN + MAX_FRAME + 1, 0);
        &mut self.bytes
    }

    pub(super) fn prepare(&mut self, size: usize, mtu: usize) -> io::Result<()> {
        self.len = 0;
        self.offset = 0;
        self.gso = None;
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid TUN virtio-net frame");
        if size <= VNET_LEN || size > VNET_LEN + MAX_FRAME {
            return Err(invalid());
        }
        let (header, ip) = self.bytes[..size].split_at_mut(VNET_LEN);
        let start = usize::from(u16::from_ne_bytes([header[6], header[7]]));
        let check_offset = usize::from(u16::from_ne_bytes([header[8], header[9]]));
        match header[1] & !GSO_ECN {
            0 => {
                if header[0] & NEEDS_CSUM != 0 {
                    let check = start + check_offset;
                    if check + 2 > ip.len() {
                        return Err(invalid());
                    }
                    // CHECKSUM_PARTIAL already includes the pseudo-header sum.
                    let checksum = !fold(sum(&ip[start..]));
                    set_u16(ip, check, if checksum == 0 { 0xffff } else { checksum });
                }
                if ip.len() > mtu {
                    return Err(invalid());
                }
            }
            kind @ (TCPV4 | TCPV6 | UDP_L4) => {
                let v6 = ip[0] >> 4 == 6;
                let min_ip = if v6 { 40 } else { 20 };
                if start < min_ip
                    || (!v6 && (ip[0] >> 4 != 4 || start != usize::from(ip[0] & 15) * 4))
                {
                    return Err(invalid());
                }
                let segment = if kind == UDP_L4 {
                    Segment::udp(ip, start, v6)
                } else {
                    Segment::tcp(ip, start, v6)
                }
                .ok_or_else(invalid)?;
                let mss = usize::from(u16::from_ne_bytes([header[4], header[5]]));
                if segment.gso_kind() != kind
                    || segment.checksum_offset() != check_offset
                    || mss == 0
                    || segment.end + mss > mtu
                    || segment.end == ip.len()
                {
                    return Err(invalid());
                }
                self.gso = Some((segment, mss));
            }
            _ => return Err(invalid()),
        }
        self.len = ip.len();
        Ok(())
    }

    pub(super) fn take(&mut self, output: &mut [u8]) -> io::Result<Option<usize>> {
        if self.len == 0 {
            return Ok(None);
        }
        let ip = &self.bytes[VNET_LEN..VNET_LEN + self.len];
        let Some((segment, mss)) = self.gso else {
            let len = std::mem::take(&mut self.len);
            copy(output, ip)?;
            return Ok(Some(len));
        };
        let payload = &ip[segment.end + self.offset..];
        let take = mss.min(payload.len());
        let len = segment.end + take;
        let out = output.get_mut(..len).ok_or_else(buffer_small)?;
        out[..segment.end].copy_from_slice(&ip[..segment.end]);
        out[segment.end..].copy_from_slice(&payload[..take]);
        if !segment.udp {
            let flags = &mut out[segment.start + 13];
            if take < payload.len() {
                *flags &= !(PSH | FIN);
            }
            if self.offset != 0 {
                *flags &= !CWR;
            }
            let seq = segment.sequence(ip).wrapping_add(self.offset as u32);
            out[segment.start + 4..segment.start + 8].copy_from_slice(&seq.to_be_bytes());
        }
        if !segment.v6 {
            let id = u16_at(ip, 4).wrapping_add((self.offset / mss) as u16);
            set_u16(out, 4, id);
        }
        segment.set_ip_length(out);
        let checksum_offset = segment.start + segment.checksum_offset();
        set_u16(out, checksum_offset, 0);
        let check = !fold(segment.pseudo_sum(out) + sum(&out[segment.start..]));
        set_u16(
            out,
            checksum_offset,
            if segment.udp && check == 0 {
                u16::MAX
            } else {
                check
            },
        );
        self.offset += take;
        if take == payload.len() {
            self.len = 0;
        }
        Ok(Some(len))
    }
}

fn buffer_small() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "TUN packet exceeds read buffer",
    )
}

fn copy(output: &mut [u8], input: &[u8]) -> io::Result<()> {
    output
        .get_mut(..input.len())
        .ok_or_else(buffer_small)?
        .copy_from_slice(input);
    Ok(())
}

/// Aggregate a contiguous run from one flow. Fragments, inconsistent IP
/// headers and invalid checksums go through the ordinary packet write path.
pub(super) fn coalesce(packets: &[&[u8]], frame: &mut Vec<u8>, udp_offload: bool) -> usize {
    let first = packets[0];
    let Some(segment) = simple_segment(first, udp_offload) else {
        return 1;
    };
    let mss = first.len() - segment.end;
    if mss == 0
        || (!segment.udp && first[segment.start + 13] != ACK)
        || !valid_checksum(segment, first)
    {
        return 1;
    }
    let mut count = 1;
    let mut len = first.len();
    for next in &packets[1..] {
        if next.len() <= segment.end
            || next.len() > first.len()
            || len + next.len() - segment.end > MAX_FRAME
            || (segment.udp && count == MAX_UDP_SEGMENTS)
            || simple_segment(next, udp_offload).is_none_or(|other| other != segment)
            || !compatible(segment, first, next, count, mss)
            || !valid_checksum(segment, next)
        {
            break;
        }
        count += 1;
        len += next.len() - segment.end;
        if next.len() < first.len() || (!segment.udp && next[segment.start + 13] & PSH != 0) {
            break;
        }
    }
    if count == 1 {
        return 1;
    }
    frame.clear();
    frame.resize(VNET_LEN, 0);
    frame[0] = NEEDS_CSUM;
    frame[1] = segment.gso_kind();
    frame[2..4].copy_from_slice(&(segment.end as u16).to_ne_bytes());
    frame[4..6].copy_from_slice(&(mss as u16).to_ne_bytes());
    frame[6..8].copy_from_slice(&(segment.start as u16).to_ne_bytes());
    frame[8..10].copy_from_slice(&(segment.checksum_offset() as u16).to_ne_bytes());
    frame.extend_from_slice(first);
    for next in &packets[1..count] {
        frame.extend_from_slice(&next[segment.end..]);
    }
    let ip = &mut frame[VNET_LEN..];
    if !segment.udp {
        ip[segment.start + 13] = packets[count - 1][segment.start + 13];
    }
    segment.set_ip_length(ip);
    set_u16(
        ip,
        segment.start + segment.checksum_offset(),
        fold(segment.pseudo_sum(ip)),
    );
    count
}

fn simple_segment(ip: &[u8], udp_offload: bool) -> Option<Segment> {
    let (start, protocol, v6) = match ip.first().map(|byte| byte >> 4) {
        Some(4)
            if ip.len() >= 20
                && ip[0] == 0x45
                && usize::from(u16_at(ip, 2)) == ip.len()
                && u16_at(ip, 6) & !0x4000 == 0 =>
        {
            (20, ip[9], false)
        }
        Some(6) if ip.len() >= 40 && usize::from(u16_at(ip, 4)) + 40 == ip.len() => {
            (40, ip[6], true)
        }
        _ => return None,
    };
    match protocol {
        6 => Segment::tcp(ip, start, v6),
        17 if udp_offload => Segment::udp(ip, start, v6).filter(|segment| {
            usize::from(u16_at(ip, segment.start + 4)) == ip.len() - start
                // IPv4 UDP is allowed to omit the checksum. Preserve it on
                // the ordinary path instead of synthesizing one.
                && u16_at(ip, segment.start + 6) != 0
        }),
        _ => None,
    }
}

fn valid_checksum(segment: Segment, ip: &[u8]) -> bool {
    (segment.v6 || fold(sum(&ip[..segment.start])) == 0xffff)
        && fold(segment.pseudo_sum(ip) + sum(&ip[segment.start..])) == 0xffff
}

fn compatible(segment: Segment, first: &[u8], next: &[u8], count: usize, mss: usize) -> bool {
    let header_matches = if segment.v6 {
        first[..4] == next[..4] && first[6..40] == next[6..40]
    } else {
        first[..2] == next[..2]
            && first[6..10] == next[6..10]
            && first[12..20] == next[12..20]
            && u16_at(first, 4).wrapping_add(count as u16) == u16_at(next, 4)
    };
    let offset = segment.start;
    if !header_matches || first[offset..offset + 4] != next[offset..offset + 4] {
        return false;
    }
    if segment.udp {
        return true;
    }
    segment.sequence(first).wrapping_add((count * mss) as u32) == segment.sequence(next)
        && first[offset + 8..offset + 13] == next[offset + 8..offset + 13]
        && next[offset + 13] & !PSH == ACK
        && first[offset + 14..offset + 16] == next[offset + 14..offset + 16]
        && first[offset + 18..segment.end] == next[offset + 18..segment.end]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segment(v6: bool, seq: u32, id: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let start = if v6 { 40 } else { 20 };
        let tcp = Segment {
            start,
            end: start + 20,
            v6,
            udp: false,
        };
        let mut packet = vec![0; tcp.end];
        packet[0] = if v6 { 0x60 } else { 0x45 };
        if v6 {
            packet[6] = 6;
            packet[7] = 64;
            packet[8..40].fill(0x42);
        } else {
            set_u16(&mut packet, 4, id);
            packet[8] = 64;
            packet[9] = 6;
            packet[12..20].fill(0x42);
        }
        packet[start..start + 4].copy_from_slice(&[0x30, 0x39, 0x01, 0xbb]);
        packet[start + 4..start + 8].copy_from_slice(&seq.to_be_bytes());
        packet[start + 12] = 5 << 4;
        packet[start + 13] = flags;
        packet.extend_from_slice(payload);
        tcp.set_ip_length(&mut packet);
        let checksum = !fold(tcp.pseudo_sum(&packet) + sum(&packet[start..]));
        set_u16(&mut packet, start + 16, checksum);
        packet
    }

    #[test]
    fn coalesced_tcp_splits_into_original_ipv4_and_ipv6_packets() {
        for v6 in [false, true] {
            let sequence = u32::MAX - 1;
            let first = segment(v6, sequence, u16::MAX, ACK, b"abcde");
            let middle = segment(v6, 3, 0, ACK, b"fghij");
            let last = segment(v6, 8, 1, ACK | PSH, b"klm");
            let mut frame = Vec::new();
            assert_eq!(coalesce(&[&first, &middle, &last], &mut frame, true), 3);
            let mut reader = ReadFrame::default();
            reader.buffer()[..frame.len()].copy_from_slice(&frame);
            reader.prepare(frame.len(), 1420).unwrap();
            let mut buffer = [0; 1420];
            for packet in [first, middle, last] {
                let len = reader.take(&mut buffer).unwrap().unwrap();
                assert_eq!(buffer[..len], packet);
            }
            assert_eq!(reader.take(&mut buffer).unwrap(), None);
        }
    }

    #[test]
    fn corrupt_or_nonconsecutive_segments_stay_unaggregated() {
        let first = segment(true, 3, 0, ACK, b"abc");
        let mut next = segment(true, 6, 0, ACK, b"def");
        let mut frame = Vec::new();
        assert_eq!(coalesce(&[&first, &next], &mut frame, true), 2);
        next[60] ^= 1;
        assert_eq!(coalesce(&[&first, &next], &mut frame, true), 1);
        let gap = segment(true, 7, 0, ACK, b"def");
        assert_eq!(coalesce(&[&first, &gap], &mut frame, true), 1);
    }

    fn datagram(v6: bool, id: u16, payload: &[u8]) -> Vec<u8> {
        let start = if v6 { 40 } else { 20 };
        let mut packet = vec![0; start + 8];
        packet[0] = if v6 { 0x60 } else { 0x45 };
        if v6 {
            packet[6] = 17;
            packet[7] = 64;
            packet[8..40].fill(0x42);
        } else {
            set_u16(&mut packet, 4, id);
            packet[8] = 64;
            packet[9] = 17;
            packet[12..20].fill(0x42);
        }
        packet[start..start + 4].copy_from_slice(&[0x30, 0x39, 0x01, 0xbb]);
        packet.extend_from_slice(payload);
        let udp = Segment::udp(&packet, start, v6).unwrap();
        udp.set_ip_length(&mut packet);
        let checksum = !fold(udp.pseudo_sum(&packet) + sum(&packet[start..]));
        set_u16(
            &mut packet,
            start + 6,
            if checksum == 0 { u16::MAX } else { checksum },
        );
        packet
    }

    #[test]
    fn coalesced_udp_preserves_both_address_families_and_a_short_tail() {
        for v6 in [false, true] {
            let first = datagram(v6, u16::MAX, &[9; 63]);
            let next = datagram(v6, 0, &[8; 63]);
            let last = datagram(v6, 1, &[7; 6]);
            let mut frame = Vec::new();
            let packets = [first.as_slice(), next.as_slice(), last.as_slice()];
            assert_eq!(coalesce(&packets, &mut frame, false), 1);
            assert_eq!(coalesce(&packets, &mut frame, true), 3);
            assert_eq!(frame[1], UDP_L4);
            let mut reader = ReadFrame::default();
            reader.buffer()[..frame.len()].copy_from_slice(&frame);
            reader.prepare(frame.len(), 1280).unwrap();
            let mut output = [0u8; 1280];
            for expected in packets {
                let length = reader.take(&mut output).unwrap().unwrap();
                assert_eq!(&output[..length], expected);
            }
            assert_eq!(reader.take(&mut output).unwrap(), None);
        }
    }

    #[test]
    fn udp_with_a_missing_checksum_or_different_ports_stays_unaggregated() {
        let first = datagram(false, 1, &[0; 64]);
        let mut no_checksum = datagram(false, 2, &[1; 64]);
        set_u16(&mut no_checksum, 26, 0);
        let mut different_port = datagram(false, 2, &[1; 64]);
        set_u16(&mut different_port, 20, 2000);
        let udp = Segment::udp(&different_port, 20, false).unwrap();
        set_u16(&mut different_port, 26, 0);
        let checksum = !fold(udp.pseudo_sum(&different_port) + sum(&different_port[20..]));
        set_u16(
            &mut different_port,
            26,
            if checksum == 0 { u16::MAX } else { checksum },
        );
        assert!(valid_checksum(udp, &different_port));
        let mut frame = Vec::new();
        assert_eq!(coalesce(&[&first, &no_checksum], &mut frame, true), 1);
        assert_eq!(coalesce(&[&first, &different_port], &mut frame, true), 1);
    }

    #[test]
    fn invalid_gso_metadata_cannot_leave_pending_segments() {
        let first = segment(true, 3, 0, ACK, b"abc");
        let next = segment(true, 6, 0, ACK, b"def");
        let mut frame = Vec::new();
        assert_eq!(coalesce(&[&first, &next], &mut frame, true), 2);
        frame[4..6].fill(0);
        let mut reader = ReadFrame::default();
        reader.buffer()[..frame.len()].copy_from_slice(&frame);
        assert_eq!(
            reader.prepare(frame.len(), 1420).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(reader.take(&mut [0; 1420]).unwrap(), None);
    }
}
