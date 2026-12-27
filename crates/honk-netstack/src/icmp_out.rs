//! Transparent-mode ICMP error generation: fixed reject mapping, RFC 1122/4443 suppression
//! (sing-tun `icmp_error.go`), bounded quotes and Linux-style rate limits.
//!
//! The caller owns the pending refusal: [`IcmpOut::emit`] either writes the packet or reports
//! why not, and a refused `TooSmall` leaves every limiter untouched so the call can be retried.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use crate::wire::{self, icmp, ipv6};
use crate::{Stack, Transmit, UdpError};

/// Quote ceiling: the whole error packet stays within the minimum MTU (RFC 1812 / RFC 4443).
const MAX_ERROR_V4: usize = 576;
const MAX_ERROR_V6: usize = 1280;
/// RFC 4443 §3.1 code 1: "communication with destination administratively prohibited".
const V6_ADMIN_PROHIBITED: u8 = 1;

pub(crate) fn quote_limit(v6: bool) -> usize {
    let cap = if v6 { MAX_ERROR_V6 } else { MAX_ERROR_V4 };
    cap - wire::ip_header_len(v6) - icmp::HEADER_LEN
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reject {
    /// Port unreachable: v4 type 3 code 3, v6 type 1 code 4.
    Unreachable,
    /// No route / host unreachable: v4 3/1, v6 1/3.
    HostUnreachable,
    /// Administratively prohibited: v4 3/13, v6 1/1.
    AdminProhibited,
    /// Fragment reassembly timeout: v4 11/1, v6 3/1.
    TimeExceeded,
    /// Frag-needed (v4 3/4) / Packet Too Big (v6 2/0); exempt from rate limits.
    PacketTooBig { mtu: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IcmpEmit {
    /// An error of this many bytes (a complete IP packet) was written to `out`.
    Sent(usize),
    /// Never answered: non-first fragment, unspecified/multicast/broadcast address, an ICMP
    /// error, or an unparseable quote.
    Suppressed,
    /// Dropped by the global or per-target limiter.
    RateLimited,
    /// `out` cannot hold the error; nothing was consumed, retry with a larger buffer.
    TooSmall,
}

#[derive(Clone, Copy, Debug)]
pub struct IcmpLimits {
    /// Global sustained rate in messages per second (Linux `icmp_msgs_per_sec`).
    pub per_sec: u32,
    /// Global burst (Linux `icmp_msgs_burst`).
    pub burst: u32,
    /// Per-target interval (Linux `icmp_ratelimit`).
    pub target_interval: Duration,
    /// Per-target burst in intervals (Linux `XRLIM_BURST_FACTOR`).
    pub target_burst: u32,
    /// Targets remembered; the least recently used is replaced.
    pub max_targets: usize,
}

impl Default for IcmpLimits {
    fn default() -> Self {
        IcmpLimits {
            per_sec: 1000,
            burst: 50,
            target_interval: Duration::from_secs(1),
            target_burst: 6,
            max_targets: 128,
        }
    }
}

struct Target {
    ip: IpAddr,
    /// Microseconds of credit, at most `target_burst * interval`.
    credit: u64,
    last: Instant,
}

struct LimiterUpdate {
    allowed: bool,
    global: u64,
    at: Instant,
    target: Option<(usize, Target)>,
}

struct ErrorPacket<'a> {
    src: IpAddr,
    dst: IpAddr,
    kind: (u8, u8),
    rest: [u8; 4],
    quote: &'a [u8],
}

/// Pure ICMP limiter state; a sharded embedding supplies its realm's serialized instance.
pub struct IcmpOut {
    limits: IcmpLimits,
    /// Global credit in micro-messages (one message costs 1_000_000).
    global: u64,
    global_last: Option<Instant>,
    targets: Vec<Target>,
    pub(crate) suppressed: u64,
    pub(crate) rate_limited: u64,
    pub(crate) sent: u64,
}

impl Default for IcmpOut {
    fn default() -> Self {
        Self::new(IcmpLimits::default())
    }
}

impl IcmpOut {
    pub fn overhead_bound(limits: IcmpLimits) -> Option<usize> {
        crate::budget::collection_peak::<Target>(limits.max_targets)
    }

    pub fn new(limits: IcmpLimits) -> IcmpOut {
        IcmpOut {
            global: u64::from(limits.burst) * MSG,
            limits,
            global_last: None,
            targets: Vec::new(),
            suppressed: 0,
            rate_limited: 0,
            sent: 0,
        }
    }

    /// Builds the error for `quoted`, the original IP packet (it may be truncated to its headers
    /// plus a few bytes). The error comes from the original destination, as the transparent
    /// stack answers for it, and goes to the original source.
    pub(crate) fn emit(
        &mut self,
        now: Instant,
        kind: Reject,
        quoted: &[u8],
        out: &mut [u8],
    ) -> IcmpEmit {
        let (packet, update) = match self.prepare(now, kind, quoted, out.len()) {
            Ok(prepared) => prepared,
            Err(result) => return result,
        };
        self.reserve_target(update.as_ref());
        let n = icmp::emit_error(
            out,
            packet.src,
            packet.dst,
            packet.kind,
            packet.rest,
            packet.quote,
        )
        .expect("validated ICMP packet extent");
        self.commit_sent(update);
        IcmpEmit::Sent(n)
    }

    /// `None` means target capacity was grown in a separate poll, without consuming the quote.
    pub(crate) fn emit_iov<E>(
        &mut self,
        now: Instant,
        kind: Reject,
        quoted: &[u8],
        max_len: usize,
        mut tx: Transmit,
        emit: &mut impl FnMut(&[u8], &[&[u8]], Transmit) -> Result<(), E>,
    ) -> Result<Option<IcmpEmit>, E> {
        let (packet, update) = match self.prepare(now, kind, quoted, max_len) {
            Ok(prepared) => prepared,
            Err(result) => return Ok(Some(result)),
        };
        if self.reserve_target(update.as_ref()) {
            return Ok(None);
        }
        let mut header = [0; ipv6::HEADER_LEN + icmp::HEADER_LEN];
        let n = icmp::emit_error_header(
            &mut header,
            packet.src,
            packet.dst,
            packet.kind,
            packet.rest,
            packet.quote,
        )
        .expect("validated ICMP header extent");
        tx.len = n + packet.quote.len();
        emit(&header[..n], &[packet.quote], tx)?;
        self.commit_sent(update);
        Ok(Some(IcmpEmit::Sent(tx.len)))
    }

    fn prepare<'a>(
        &mut self,
        now: Instant,
        kind: Reject,
        quoted: &'a [u8],
        max_len: usize,
    ) -> Result<(ErrorPacket<'a>, Option<LimiterUpdate>), IcmpEmit> {
        let Some(orig) = inspect(quoted) else {
            self.suppressed += 1;
            return Err(IcmpEmit::Suppressed);
        };
        if orig.suppressed() {
            self.suppressed += 1;
            return Err(IcmpEmit::Suppressed);
        }
        let v6 = orig.src.is_ipv6();
        let ip_len = wire::ip_header_len(v6);
        let quote = &quoted[..quoted.len().min(quote_limit(v6))];
        if max_len < ip_len + icmp::HEADER_LEN + quote.len() {
            return Err(IcmpEmit::TooSmall);
        }
        let ((ty, code), rest) = match (kind, v6) {
            (Reject::Unreachable, false) => ((3, 3), [0; 4]),
            (Reject::Unreachable, true) => ((1, 4), [0; 4]),
            (Reject::HostUnreachable, false) => ((3, 1), [0; 4]),
            (Reject::HostUnreachable, true) => ((1, 3), [0; 4]),
            (Reject::AdminProhibited, false) => ((3, 13), [0; 4]),
            (Reject::AdminProhibited, true) => ((1, V6_ADMIN_PROHIBITED), [0; 4]),
            (Reject::TimeExceeded, false) => ((11, 1), [0; 4]),
            (Reject::TimeExceeded, true) => ((3, 1), [0; 4]),
            (Reject::PacketTooBig { mtu }, false) => {
                let [hi, lo] = u16::try_from(mtu).unwrap_or(u16::MAX).to_be_bytes();
                ((3, 4), [0, 0, hi, lo])
            }
            (Reject::PacketTooBig { mtu }, true) => ((2, 0), mtu.to_be_bytes()),
        };
        let update = if matches!(kind, Reject::PacketTooBig { .. }) {
            None
        } else {
            let update = self.allow_peek(now, orig.src);
            if !update.allowed {
                self.commit(update);
                self.rate_limited += 1;
                return Err(IcmpEmit::RateLimited);
            }
            Some(update)
        };
        Ok((
            ErrorPacket {
                src: orig.dst,
                dst: orig.src,
                kind: (ty, code),
                rest,
                quote,
            },
            update,
        ))
    }

    /// Both limiters must agree before either is charged.
    fn allow_peek(&self, now: Instant, target: IpAddr) -> LimiterUpdate {
        let now = self.global_last.map_or(now, |last| now.max(last));
        let l = self.limits;
        let cap = u64::from(l.burst) * MSG;
        let global = match self.global_last {
            None => cap,
            Some(last) => {
                let us = now.saturating_duration_since(last).as_micros() as u64;
                self.global
                    .saturating_add(us.saturating_mul(u64::from(l.per_sec)))
            }
        }
        .min(cap);
        let mut update = LimiterUpdate {
            allowed: false,
            global,
            at: now,
            target: None,
        };
        if global < MSG {
            return update;
        }
        let interval = (l.target_interval.as_micros() as u64).max(1);
        let burst = interval.saturating_mul(u64::from(l.target_burst));
        let slot = self.targets.iter().position(|t| t.ip == target);
        let credit = slot.map_or(burst, |i| {
            let t = &self.targets[i];
            let us = now.saturating_duration_since(t.last).as_micros() as u64;
            t.credit.saturating_add(us).min(burst)
        });
        update.allowed = credit >= interval;
        let slot = if update.allowed {
            update.global -= MSG;
            slot.or_else(|| {
                if self.targets.len() < l.max_targets {
                    Some(self.targets.len())
                } else {
                    self.targets
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, t)| t.last)
                        .map(|(i, _)| i)
                }
            })
        } else {
            slot
        };
        update.target = slot.map(|i| {
            (
                i,
                Target {
                    ip: target,
                    credit: if update.allowed {
                        credit - interval
                    } else {
                        credit
                    },
                    last: now,
                },
            )
        });
        update
    }

    fn reserve_target(&mut self, update: Option<&LimiterUpdate>) -> bool {
        if update
            .and_then(|update| update.target.as_ref())
            .is_some_and(|(i, _)| *i == self.targets.capacity())
        {
            self.targets.reserve(1);
            true
        } else {
            false
        }
    }

    fn commit(&mut self, update: LimiterUpdate) {
        self.global_last = Some(update.at);
        self.global = update.global;
        if let Some((i, entry)) = update.target {
            if i == self.targets.len() {
                debug_assert!(i < self.targets.capacity());
                self.targets.push(entry);
            } else {
                self.targets[i] = entry;
            }
        }
    }

    fn commit_sent(&mut self, update: Option<LimiterUpdate>) {
        if let Some(update) = update {
            self.commit(update);
        }
        self.sent += 1;
    }

    #[cfg(test)]
    fn allow(&mut self, now: Instant, target: IpAddr) -> bool {
        let update = self.allow_peek(now, target);
        let allowed = update.allowed;
        self.reserve_target(Some(&update));
        self.commit(update);
        allowed
    }

    #[cfg(test)]
    pub(crate) fn limiter_snapshot(&self) -> impl std::fmt::Debug + Eq + use<> {
        (
            self.global,
            self.global_last,
            self.targets.capacity(),
            self.targets
                .iter()
                .map(|t| (t.ip, t.credit, t.last))
                .collect::<Vec<_>>(),
        )
    }
}

const MSG: u64 = 1_000_000;

impl Stack {
    /// Writes the ICMP error `kind` for `original` (the offending IP packet, at least its headers
    /// plus eight bytes) into `out`. `Ok(None)` means it was suppressed or rate limited by design.
    pub(crate) fn send_icmp(
        &mut self,
        now: Instant,
        kind: Reject,
        original: &[u8],
        out: &mut [u8],
    ) -> Result<Option<usize>, UdpError> {
        self.send_icmp_with_state(now, kind, original, out, None)
    }

    pub(crate) fn send_icmp_with_state(
        &mut self,
        now: Instant,
        kind: Reject,
        original: &[u8],
        out: &mut [u8],
        icmp: Option<&mut IcmpOut>,
    ) -> Result<Option<usize>, UdpError> {
        if self.has_realm_resources() && icmp.is_none() {
            return Err(UdpError::Busy);
        }
        self.now = now;
        match icmp
            .unwrap_or(&mut self.icmp_out)
            .emit(now, kind, original, out)
        {
            IcmpEmit::Sent(n) => {
                self.counters.tx_packets += 1;
                Ok(Some(n))
            }
            IcmpEmit::Suppressed | IcmpEmit::RateLimited => Ok(None),
            IcmpEmit::TooSmall => Err(UdpError::BufferTooSmall),
        }
    }

    /// Tells the sender of `original` that it exceeds `mtu` (IPv4 fragmentation needed, IPv6
    /// Packet Too Big). Exempt from the ICMP rate limits, as on Linux and gVisor.
    pub fn packet_too_big(
        &mut self,
        now: Instant,
        mtu: u32,
        original: &[u8],
        out: &mut [u8],
    ) -> Result<Option<usize>, UdpError> {
        self.send_icmp(now, Reject::PacketTooBig { mtu }, original, out)
    }

    /// Emits PTB with the capture realm's serialized state, retaining the normal exemption.
    pub fn packet_too_big_with_icmp(
        &mut self,
        now: Instant,
        mtu: u32,
        original: &[u8],
        out: &mut [u8],
        icmp: &mut crate::IcmpState,
    ) -> Result<Option<usize>, UdpError> {
        self.send_icmp_with_state(now, Reject::PacketTooBig { mtu }, original, out, Some(icmp))
    }
}

struct Original<'a> {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    non_first_fragment: bool,
    l4: &'a [u8],
}

impl Original<'_> {
    fn suppressed(&self) -> bool {
        let special = |a: IpAddr| {
            a.is_unspecified() || a.is_multicast() || a == IpAddr::V4(Ipv4Addr::BROADCAST)
        };
        if self.non_first_fragment || special(self.src) || special(self.dst) {
            return true;
        }
        if self.proto == wire::PROTO_TCP && self.l4.get(13).is_some_and(|flags| flags & 4 != 0) {
            return true;
        }
        match (self.proto, self.l4.first()) {
            // RFC 1122 §3.2.2: never answer an ICMP error. Types beyond the table Linux knows
            // are treated as errors too.
            (wire::PROTO_ICMP, Some(t)) => matches!(t, 3 | 4 | 5 | 11 | 12) || *t > 18,
            // RFC 4443 §2.4(e): types below 128 are errors.
            (wire::PROTO_ICMPV6, Some(t)) => *t < 128,
            (wire::PROTO_ICMP | wire::PROTO_ICMPV6, None) => true,
            _ => false,
        }
    }
}

/// Lenient decoding of an original that may be cut anywhere after its headers.
fn inspect(pkt: &[u8]) -> Option<Original<'_>> {
    match pkt.first()? >> 4 {
        4 => {
            let ihl = usize::from(pkt[0] & 0x0F) * 4;
            if pkt.len() < 20 || ihl < 20 || pkt.len() < ihl {
                return None;
            }
            Some(Original {
                src: IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
                dst: IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
                proto: pkt[9],
                non_first_fragment: u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1FFF != 0,
                l4: &pkt[ihl..],
            })
        }
        6 => {
            if pkt.len() < ipv6::HEADER_LEN {
                return None;
            }
            let mut walk = ipv6::walk_ext_headers(pkt, ipv6::HEADER_LEN, pkt.len(), pkt[6]).ok()?;
            let (src, dst) = ipv6::addrs(pkt);
            if walk.proto == 44 {
                let h = pkt.get(walk.off..walk.off + ipv6::FRAGMENT_HEADER_LEN)?;
                if u16::from_be_bytes([h[2], h[3]]) & 0xFFF8 != 0 {
                    return None;
                }
                walk = ipv6::walk_ext_headers(
                    pkt,
                    walk.off + ipv6::FRAGMENT_HEADER_LEN,
                    pkt.len(),
                    h[0],
                )
                .ok()?;
                if walk.proto == 44 {
                    return None;
                }
            }
            Some(Original {
                src: IpAddr::V6(src),
                dst: IpAddr::V6(dst),
                proto: walk.proto,
                non_first_fragment: false,
                l4: &pkt[walk.off..],
            })
        }
        _ => None,
    }
}

pub(crate) fn quote_metadata(packet: &[u8]) -> Option<wire::icmp::Quote> {
    let original = inspect(packet)?;
    if original.suppressed()
        || original.l4.len() < 8
        || (original.proto == wire::PROTO_TCP && original.l4.len() < 14)
    {
        return None;
    }
    let ports = match original.proto {
        wire::PROTO_TCP | wire::PROTO_UDP => Some((
            u16::from_be_bytes(original.l4[..2].try_into().ok()?),
            u16::from_be_bytes(original.l4[2..4].try_into().ok()?),
        )),
        wire::PROTO_ICMP if original.src.is_ipv4() => None,
        wire::PROTO_ICMPV6 if original.src.is_ipv6() => None,
        _ => return None,
    };
    Some(wire::icmp::Quote {
        source: original.src,
        destination: original.dst,
        protocol: original.proto,
        ports,
    })
}

