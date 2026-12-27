//! Cross-platform in-process TCP MSS clamping for TUN / P2P tunnel packets.
//!
//! Clamps the TCP Maximum Segment Size option on SYN and SYN-ACK packets in
//! place and updates the TCP checksum incrementally (RFC 1624) without any
//! platform-specific firewall tools such as `iptables TCPMSS`.

const IPPROTO_TCP: u8 = 6;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_OPT_EOL: u8 = 0;
const TCP_OPT_NOP: u8 = 1;
const TCP_OPT_MSS: u8 = 2;
const TCP_OPT_MSS_LEN: u8 = 4;

/// Clamp the TCP MSS option on IPv4/IPv6 SYN and SYN-ACK packets so segments
/// traversing a tunnel with `tun_mtu` never trigger PMTU blackholes.
///
/// Returns `true` if the packet's MSS option was modified in place.
pub fn clamp_tcp_syn_mss(packet: &mut [u8], tun_mtu: u16) -> bool {
    if packet.is_empty() {
        return false;
    }

    let version = packet[0] >> 4;
    let (tcp_offset, max_mss) = match version {
        4 => {
            if packet.len() < 20 {
                return false;
            }
            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl + 20 {
                return false;
            }
            if packet[9] != IPPROTO_TCP {
                return false;
            }
            // Only clamp the first fragment (fragment offset == 0).
            let frag_field = u16::from_be_bytes([packet[6], packet[7]]);
            if (frag_field & 0x1fff) != 0 {
                return false;
            }
            // 20B IPv4 + 20B TCP header; keep a minimum valid MSS of 536.
            let max_mss = tun_mtu.saturating_sub(40).max(536);
            (ihl, max_mss)
        }
        6 => {
            if packet.len() < 40 + 20 {
                return false;
            }
            if packet[6] != IPPROTO_TCP {
                return false;
            }
            // 40B IPv6 + 20B TCP header; keep a minimum valid MSS of 536.
            let max_mss = tun_mtu.saturating_sub(60).max(536);
            (40, max_mss)
        }
        _ => return false,
    };

    let tcp = &mut packet[tcp_offset..];
    if tcp.len() < 20 {
        return false;
    }
    let flags = tcp[13];
    if (flags & TCP_FLAG_SYN) == 0 {
        return false;
    }

    let data_offset = ((tcp[12] >> 4) as usize) * 4;
    if data_offset <= 20 || data_offset > tcp.len() {
        return false;
    }

    let mut pos = 20;
    while pos < data_offset {
        match tcp[pos] {
            TCP_OPT_EOL => break,
            TCP_OPT_NOP => {
                pos += 1;
            }
            kind => {
                if pos + 1 >= data_offset {
                    break;
                }
                let opt_len = tcp[pos + 1] as usize;
                if opt_len < 2 || pos + opt_len > data_offset {
                    break;
                }
                if kind == TCP_OPT_MSS && opt_len == TCP_OPT_MSS_LEN as usize {
                    let current_mss = u16::from_be_bytes([tcp[pos + 2], tcp[pos + 3]]);
                    if current_mss <= max_mss {
                        return false;
                    }
                    tcp[pos + 2..pos + 4].copy_from_slice(&max_mss.to_be_bytes());
                    let odd_offset = ((pos + 2) & 1) == 1;
                    update_tcp_checksum_u16(tcp, current_mss, max_mss, odd_offset);
                    return true;
                }
                pos += opt_len;
            }
        }
    }

    false
}

/// Incremental RFC 1624 checksum update for one 16-bit big-endian field at either
/// even or odd byte offset within the TCP header.
#[inline]
fn update_tcp_checksum_u16(tcp: &mut [u8], old_val: u16, new_val: u16, odd_offset: bool) {
    let old_word = if odd_offset { old_val.swap_bytes() } else { old_val };
    let new_word = if odd_offset { new_val.swap_bytes() } else { new_val };
    let old_csum = u16::from_be_bytes([tcp[16], tcp[17]]);
    let mut sum = (!old_csum) as u32;
    sum += (!old_word) as u32;
    sum += new_word as u32;
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let new_csum = !(sum as u16);
    tcp[16..18].copy_from_slice(&new_csum.to_be_bytes());
}
