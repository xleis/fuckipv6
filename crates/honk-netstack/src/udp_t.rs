//! Transparent UDP: stateless receive (every datagram carries `(src, dst)`) and stateless send
//! from any source address, fragmenting replies larger than the MTU like the kernel's reply
//! sockets (no DF, per-datagram identification, up to 64 KiB).
//!
//! Fragmentation continuation: `udp_send_from` writes the first packet into the caller's `out`.
//! The remaining fragments of an oversized datagram are stack state in [`UdpTx`] (the checksummed
//! datagram, copied once) and are pulled with `Stack::poll_udp_frag`, one packet per call, in
//! FIFO order. Nothing is lost when the driver is slow: the queue is bounded, and a send that
//! would exceed it fails with [`UdpError::Busy`] before consuming anything.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use crate::icmp_out::Reject;
use crate::offload::{GsoKind, GsoTx, MAX_USO_RX, MAX_USO_TX, RxMeta, Transmit, TxCaps, TxCsum};
use crate::tcp::output::Output;
use crate::wire::{self, IpPacket, ipv4, ipv6};
use crate::{DropReason, IovTransmit, MemoryBudget, Rx, SourceContext, Stack, UdpError};

/// Why a transparent UDP datagram is refused (ICMP mapping of the design, §3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpRefuse {
    /// Nothing listens: port unreachable.
    PortUnreachable,
    /// No route to the destination: host unreachable.
    HostUnreachable,
    /// Policy refusal: administratively prohibited.
    AdminProhibited,
}

/// Capacity of datagrams waiting for later fragments, also subject to the shared budget.
pub(crate) const MAX_PENDING_BYTES: usize = 512 * 1024;
const UDP_HEADER: usize = 8;

struct Pending {
    src: IpAddr,
    dst: IpAddr,
    id: u32,
    source: Option<SourceContext>,
    /// UDP header, payload and checksum.
    datagram: Vec<u8>,
    /// Offset of the next fragment within `datagram`.
    next: usize,
    /// Data bytes per fragment (a multiple of 8).
    chunk: usize,
}

impl Pending {
    fn fragment(&self, out: &mut [u8]) -> Option<(usize, &[u8])> {
        let end = (self.next + self.chunk).min(self.datagram.len());
        let payload = &self.datagram[self.next..end];
        let n = payload.len();
        let more = end < self.datagram.len();
        let (iplen, extra) = match (self.src, self.dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                let h = ipv4::emit_fragment(
                    out,
                    s,
                    d,
                    wire::PROTO_UDP,
                    n,
                    (self.id as u16, self.next, more),
                )?;
                (h, 0)
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                let h = ipv6::emit(out, s, d, 44, ipv6::FRAGMENT_HEADER_LEN + n)?;
                let f = ipv6::emit_fragment_header(
                    out.get_mut(h..)?,
                    wire::PROTO_UDP,
                    self.next,
                    more,
                    self.id,
                )?;
                (h, f)
            }
            _ => return None,
        };
        Some((iplen + extra, payload))
    }

    /// Writes the next fragment and advances only when it fits.
    fn emit(&mut self, out: &mut [u8]) -> Option<usize> {
        let (header_len, payload) = self.fragment(out)?;
        let end = header_len + payload.len();
        out.get_mut(header_len..end)?.copy_from_slice(payload);
        self.next += payload.len();
        Some(end)
    }

    fn done(&self) -> bool {
        self.next >= self.datagram.len()
    }
}

pub(crate) struct UdpTx {
    queue: VecDeque<Pending>,
    bytes: usize,
    budget: Option<Arc<MemoryBudget>>,
    pending_budget: Option<Arc<MemoryBudget>>,
    /// Next IP identification; sequential from a keyed start, so ids never repeat within 2^16
    /// datagrams (IPv4) while still not starting at a guessable value.
    ident: u32,
}

impl Drop for UdpTx {
    fn drop(&mut self) {
        self.queue.clear();
        if let Some(budget) = &self.budget
            && self.bytes != 0
        {
            budget.refund(self.bytes);
        }
        if let Some(budget) = &self.pending_budget {
            budget.refund(self.bytes);
        }
    }
}

impl UdpTx {
    pub(crate) fn overhead_bound(mtu: usize) -> Option<usize> {
        crate::budget::collection_peak::<Pending>(Self::pending_bound(mtu))
    }

    pub(crate) fn pending_bound(mtu: usize) -> usize {
        // IPv6's larger header gives the smallest UDP datagram that needs queueing.
        let min_datagram = mtu.saturating_sub(wire::ip_header_len(true)) + 1;
        MAX_PENDING_BYTES / min_datagram
    }

    pub(crate) fn new(secret: &[u8; 32], budget: Option<Arc<MemoryBudget>>) -> UdpTx {
        let h = blake3::keyed_hash(secret, b"honk-netstack udp ident");
        UdpTx {
            queue: VecDeque::new(),
            bytes: 0,
            budget,
            pending_budget: None,
            ident: u32::from_le_bytes([
                h.as_bytes()[0],
                h.as_bytes()[1],
                h.as_bytes()[2],
                h.as_bytes()[3],
            ]),
        }
    }

    pub(crate) fn with_pending_budget(&mut self, budget: Arc<MemoryBudget>) {
        debug_assert_eq!(self.bytes, 0);
        self.pending_budget = Some(budget);
    }

    pub(crate) fn pending(&self) -> bool {
        !self.queue.is_empty()
    }

    pub(crate) fn pending_replies(&self) -> impl Iterator<Item = wire::icmp::Quote> + '_ {
        self.queue.iter().map(|pending| wire::icmp::Quote {
            source: pending.dst,
            destination: pending.src,
            protocol: wire::PROTO_UDP,
            ports: Some((
                u16::from_be_bytes([pending.datagram[2], pending.datagram[3]]),
                u16::from_be_bytes([pending.datagram[0], pending.datagram[1]]),
            )),
        })
    }

    pub(crate) fn retains_source_output_with_lineage(&self, lineage: std::num::NonZeroU64) -> bool {
        self.queue.iter().any(|pending| {
            pending
                .source
                .is_some_and(|source| source.lineage == lineage)
        })
    }

    pub(crate) fn visit_retained_source_contexts(&self, mut visit: impl FnMut(SourceContext)) {
        for pending in &self.queue {
            if let Some(source) = pending.source {
                visit(source);
            }
        }
    }

    /// Writes the datagram (or its first fragment) to `out`. Errors consume nothing.
    pub(crate) fn send_from(
        &mut self,
        mtu: usize,
        (src, dst): (SocketAddr, SocketAddr),
        payload: &[u8],
        source: Option<SourceContext>,
        partial: bool,
        out: &mut [u8],
    ) -> Result<Transmit, UdpError> {
        if src.is_ipv4() != dst.is_ipv4() {
            return Err(UdpError::FamilyMismatch);
        }
        let v6 = dst.is_ipv6();
        let ip_len = wire::ip_header_len(v6);
        let udp_len = UDP_HEADER + payload.len();
        // 65535 bounds the UDP length field and, for IPv4, the IP total length.
        if udp_len > usize::from(u16::MAX) || (!v6 && ip_len + udp_len > usize::from(u16::MAX)) {
            return Err(UdpError::TooLarge);
        }
        let id = self.ident;
        if ip_len + udp_len <= mtu {
            let packet = ip_len + udp_len;
            if out.len() < packet {
                return Err(UdpError::BufferTooSmall);
            }
            let csum = Self::whole((src, dst), payload, id, out, ip_len, partial)?;
            self.ident = self.ident.wrapping_add(1);
            return Ok(Transmit {
                source,
                csum,
                ..Transmit::plain(packet)
            });
        }
        let frag_extra = if v6 { ipv6::FRAGMENT_HEADER_LEN } else { 0 };
        let chunk = (mtu.saturating_sub(ip_len + frag_extra)) & !7;
        if chunk == 0 {
            return Err(UdpError::TooLarge);
        }
        if !self.queue.is_empty() && self.bytes + udp_len > MAX_PENDING_BYTES {
            return Err(UdpError::Busy);
        }
        if out.len() < ip_len + frag_extra + chunk.min(udp_len) {
            return Err(UdpError::BufferTooSmall);
        }
        if self
            .pending_budget
            .as_ref()
            .is_some_and(|b| !b.try_charge(udp_len))
        {
            return Err(UdpError::Busy);
        }
        if self.budget.as_ref().is_some_and(|b| !b.try_charge(udp_len)) {
            if let Some(budget) = &self.pending_budget {
                budget.refund(udp_len);
            }
            return Err(UdpError::Busy);
        }
        let mut datagram = vec![0u8; udp_len].into_boxed_slice().into_vec();
        wire::udp::emit_datagram(&mut datagram, src, dst, payload)
            .expect("validated UDP length and buffer");
        let mut p = Pending {
            src: src.ip(),
            dst: dst.ip(),
            id,
            source,
            datagram,
            next: 0,
            chunk,
        };
        let n = p.emit(out).expect("validated first fragment buffer");
        self.ident = self.ident.wrapping_add(1);
        self.bytes += udp_len;
        self.queue.push_back(p);
        Ok(Transmit {
            source,
            ..Transmit::plain(n)
        })
    }

    /// An unfragmented datagram: no DF, identification set, like a kernel UDP socket.
    fn whole(
        (src, dst): (SocketAddr, SocketAddr),
        payload: &[u8],
        id: u32,
        out: &mut [u8],
        ip_len: usize,
        partial: bool,
    ) -> Result<TxCsum, UdpError> {
        let udp_len = UDP_HEADER + payload.len();
        match (src.ip(), dst.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                ipv4::emit_fragment(out, s, d, wire::PROTO_UDP, udp_len, (id as u16, 0, false))
            }
            _ => wire::emit_ip_header(out, src.ip(), dst.ip(), wire::PROTO_UDP, udp_len),
        }
        .ok_or(UdpError::BufferTooSmall)?;
        if partial {
            wire::udp::emit_datagram_partial(&mut out[ip_len..], src, dst, payload)
                .ok_or(UdpError::BufferTooSmall)?;
            Ok(TxCsum::Partial {
                start: ip_len as u16,
                offset: 6,
            })
        } else {
            wire::udp::emit_datagram(&mut out[ip_len..], src, dst, payload)
                .ok_or(UdpError::BufferTooSmall)?;
            Ok(TxCsum::Full)
        }
    }

    /// One USO packet: a single IP header and UDP header over `payload` cut into `size`-byte
    /// datagrams by the driver. The checksum field holds the pseudo-header sum
    /// (`CHECKSUM_PARTIAL`). Errors consume nothing.
    fn send_gso(
        &mut self,
        mtu: usize,
        (src, dst): (SocketAddr, SocketAddr),
        payloads: &[&[u8]],
        payload_len: usize,
        size: usize,
        out: &mut [u8],
    ) -> Result<Transmit, UdpError> {
        let v6 = dst.is_ipv6();
        let ip_len = wire::ip_header_len(v6);
        let udp_len = UDP_HEADER
            .checked_add(payload_len)
            .ok_or(UdpError::TooLarge)?;
        // Every segment is a whole datagram on the wire and must fit the MTU by itself.
        if payload_len.div_ceil(size) > MAX_USO_TX
            || ip_len + UDP_HEADER + size > mtu
            || udp_len > usize::from(u16::MAX)
            || (!v6 && ip_len + udp_len > usize::from(u16::MAX))
        {
            return Err(UdpError::TooLarge);
        }
        let packet = ip_len + udp_len;
        if out.len() < packet {
            return Err(UdpError::BufferTooSmall);
        }
        match (src.ip(), dst.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => ipv4::emit_fragment(
                out,
                s,
                d,
                wire::PROTO_UDP,
                udp_len,
                (self.ident as u16, 0, false),
            ),
            _ => wire::emit_ip_header(out, src.ip(), dst.ip(), wire::PROTO_UDP, udp_len),
        }
        .ok_or(UdpError::BufferTooSmall)?;
        let mut data = wire::udp::partial_payload(&mut out[ip_len..], src, dst, payload_len)
            .ok_or(UdpError::TooLarge)?;
        for &piece in payloads {
            let (head, tail) = data.split_at_mut(piece.len());
            head.copy_from_slice(piece);
            data = tail;
        }
        // IPv4 GSO assigns consecutive IDs to its non-DF datagrams. Reserve the whole run so the
        // next plain or fragmented send cannot reuse one while those datagrams are in flight.
        self.ident = self.ident.wrapping_add(payload_len.div_ceil(size) as u32);
        Ok(Transmit {
            len: packet,
            gso: Some(GsoTx {
                kind: GsoKind::UdpL4,
                size: size as u16,
                hdr_len: (ip_len + UDP_HEADER) as u16,
            }),
            csum: TxCsum::Partial {
                start: ip_len as u16,
                offset: 6,
            },
            flow: None,
            source: None,
        })
    }

    /// Next queued fragment. `Blocked` keeps it queued for a larger buffer.
    pub(crate) fn poll(&mut self, out: &mut [u8], tx: &mut Transmit) -> Output {
        let Some(p) = self.queue.front_mut() else {
            return Output::None;
        };
        let Some(n) = p.emit(out) else {
            return Output::Blocked;
        };
        tx.source = p.source;
        if p.done() {
            self.release_front();
        }
        Output::Sent(n)
    }

    pub(crate) fn poll_iov<E>(
        &mut self,
        max_len: usize,
        emit: &mut impl FnMut(&[u8], &[&[u8]], Transmit) -> Result<(), E>,
    ) -> Result<IovTransmit, E> {
        let Some(p) = self.queue.front_mut() else {
            return Ok(IovTransmit::Idle);
        };
        let mut header = [0; ipv6::HEADER_LEN + ipv6::FRAGMENT_HEADER_LEN];
        let (header_len, payload) = p.fragment(&mut header).expect("validated UDP fragment");
        let len = header_len + payload.len();
        if len > max_len {
            return Ok(IovTransmit::BufferTooSmall);
        }
        let tx = Transmit {
            source: p.source,
            ..Transmit::plain(len)
        };
        emit(&header[..header_len], &[payload], tx)?;
        p.next += payload.len();
        if p.done() {
            self.release_front();
        }
        Ok(IovTransmit::Packet(tx))
    }

    fn release_front(&mut self) {
        let p = self.queue.pop_front().expect("front");
        let freed = p.datagram.capacity();
        drop(p);
        self.bytes -= freed;
        if let Some(budget) = &self.budget {
            budget.refund(freed);
        }
        if let Some(budget) = &self.pending_budget {
            budget.refund(freed);
        }
    }

    #[cfg(any(test, feature = "fuzz-checks"))]
    pub(crate) fn check(&self) {
        let sum: usize = self.queue.iter().map(|p| p.datagram.capacity()).sum();
        assert_eq!(sum, self.bytes);
        assert!(self.queue.iter().all(|p| !p.done()));
        assert!(self.queue.len() <= 1 || self.bytes <= MAX_PENDING_BYTES);
        if let Some(budget) = &self.pending_budget {
            assert!(self.bytes <= budget.used());
            assert!(budget.used() <= MAX_PENDING_BYTES);
        }
    }
}

impl Stack {
    /// Sends `payload` from any source address (a transparent reply comes from the datagram's
    /// original destination). Returns the length of the packet written to `out`; an oversized
    /// datagram is fragmented to the MTU and its remaining fragments are drained with
    /// [`Stack::poll_transmit`], which also sets [`Stack::take_tx_wakeup`].
    pub fn udp_send_from(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, UdpError> {
        self.udp_send_from_with(src, dst, payload, TxCaps::NONE, out)
            .map(|tx| tx.len)
    }

    /// Sends one UDP datagram. Only transparent drivers advertising the destination family's
    /// UDP checksum capability may receive a partial checksum; fragments always carry `Full`.
    pub fn udp_send_from_with(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
        caps: TxCaps,
        out: &mut [u8],
    ) -> Result<Transmit, UdpError> {
        self.send_udp_from(
            src,
            dst,
            payload,
            None,
            self.transparent() && caps.udp_csum(dst.is_ipv6()),
            out,
        )
    }

    /// Sends a reply with its original immutable source on the first and all later fragments.
    /// Requires `prepare_source_context`; refusal consumes no packet or output storage.
    pub fn udp_send_from_with_context(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
        source: SourceContext,
        out: &mut [u8],
    ) -> Result<Transmit, UdpError> {
        if !self.table.has_sources() {
            return Err(UdpError::Busy);
        }
        self.send_udp_from(src, dst, payload, Some(source), false, out)
    }

    fn send_udp_from(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
        source: Option<SourceContext>,
        partial: bool,
        out: &mut [u8],
    ) -> Result<Transmit, UdpError> {
        let tx = self.udp_tx.send_from(
            usize::from(self.cfg.mtu),
            (src, dst),
            payload,
            source,
            partial,
            out,
        )?;
        self.counters.tx_packets += 1;
        if self.udp_tx.pending() {
            self.tx_wakeup = true;
        }
        Ok(tx)
    }

    /// [`Stack::udp_send_from`] for a driver with UDP segmentation offload (`caps.uso4` / `uso6`,
    /// transparent mode): `payload` is the concatenation of datagrams of `size` bytes, the last
    /// possibly shorter, sent as one packet that the driver cuts back into those datagrams
    /// ([`Transmit::gso`], [`TxCsum::Partial`]); boundaries are preserved. At most 64 datagrams,
    /// each fitting the MTU together with its headers, else [`UdpError::TooLarge`]. A payload of
    /// at most one datagram is an ordinary send (fragmenting if over the MTU, like
    /// `udp_send_from`). Without the capability, [`UdpError::Offload`]; nothing is consumed on
    /// error.
    pub fn udp_send_gso_from(
        &mut self,
        (src, dst): (SocketAddr, SocketAddr),
        payload: &[u8],
        size: u16,
        caps: TxCaps,
        out: &mut [u8],
    ) -> Result<Transmit, UdpError> {
        let size = usize::from(size);
        if size == 0 {
            return Err(UdpError::TooLarge);
        }
        if payload.len() <= size {
            return self
                .udp_send_from(src, dst, payload, out)
                .map(Transmit::plain);
        }
        self.send_udp_gso((src, dst), &[payload], payload.len(), size, caps, out)
    }

    /// Encode two or more logical datagrams directly into `out`, without joining their storage.
    /// All must have the first datagram's length except for a possibly shorter, nonempty tail.
    pub fn udp_send_gso_slices_from(
        &mut self,
        pair: (SocketAddr, SocketAddr),
        segments: &[&[u8]],
        caps: TxCaps,
        out: &mut [u8],
    ) -> Result<Transmit, UdpError> {
        let [first, middle @ .., last] = segments else {
            return Err(UdpError::TooLarge);
        };
        let size = first.len();
        if segments.len() > MAX_USO_TX
            || size == 0
            || size > usize::from(u16::MAX)
            || last.is_empty()
            || last.len() > size
            || middle.iter().any(|p| p.len() != size)
        {
            return Err(UdpError::TooLarge);
        }
        let len = size * (segments.len() - 1) + last.len();
        self.send_udp_gso(pair, segments, len, size, caps, out)
    }

    /// Largest UDP payload fitting one unfragmented segment at this stack's logical MTU.
    pub fn udp_segment_capacity(&self, ipv6: bool) -> usize {
        usize::from(self.cfg.mtu).saturating_sub(wire::ip_header_len(ipv6) + UDP_HEADER)
    }

    fn send_udp_gso(
        &mut self,
        (src, dst): (SocketAddr, SocketAddr),
        parts: &[&[u8]],
        len: usize,
        size: usize,
        caps: TxCaps,
        out: &mut [u8],
    ) -> Result<Transmit, UdpError> {
        if src.is_ipv4() != dst.is_ipv4() {
            return Err(UdpError::FamilyMismatch);
        }
        if !self.transparent() || !caps.uso(dst.is_ipv6()) {
            return Err(UdpError::Offload);
        }
        let tx =
            self.udp_tx
                .send_gso(usize::from(self.cfg.mtu), (src, dst), parts, len, size, out)?;
        self.counters.tx_packets += 1;
        Ok(tx)
    }

    /// Answers a refused transparent datagram with the matching ICMP error, written to `out`.
    /// `original` is the datagram's IP packet (headers plus at least eight bytes). `Ok(None)`:
    /// suppressed or rate limited (see `icmp_out`); `Err(BufferTooSmall)` consumes nothing.
    pub fn udp_refuse(
        &mut self,
        now: Instant,
        how: UdpRefuse,
        original: &[u8],
        out: &mut [u8],
    ) -> Result<Option<usize>, UdpError> {
        self.send_udp_refusal(now, how, original, out, None)
    }

    /// Emits a refusal using the capture realm's shared, externally serialized limiter.
    pub fn udp_refuse_with_icmp(
        &mut self,
        now: Instant,
        how: UdpRefuse,
        original: &[u8],
        out: &mut [u8],
        icmp: &mut crate::IcmpState,
    ) -> Result<Option<usize>, UdpError> {
        self.send_udp_refusal(now, how, original, out, Some(icmp))
    }

    fn send_udp_refusal(
        &mut self,
        now: Instant,
        how: UdpRefuse,
        original: &[u8],
        out: &mut [u8],
        icmp: Option<&mut crate::IcmpState>,
    ) -> Result<Option<usize>, UdpError> {
        let kind = match how {
            UdpRefuse::PortUnreachable => Reject::Unreachable,
            UdpRefuse::HostUnreachable => Reject::HostUnreachable,
            UdpRefuse::AdminProhibited => Reject::AdminProhibited,
        };
        self.send_icmp_with_state(now, kind, original, out, icmp)
    }

    /// Pulls the next fragment of an earlier oversized `udp_send_from`.
    pub(crate) fn poll_udp_frag(&mut self, out: &mut [u8], tx: &mut Transmit) -> Output {
        let r = self.udp_tx.poll(out, tx);
        if matches!(r, Output::Sent(_)) {
            self.counters.tx_packets += 1;
        }
        r
    }
}

/// Receives one UDP datagram for any destination. `meta` is the driver's (transparent mode only,
/// see `Stack::receive_reported`): a trusted checksum skips verification, a USO super-packet becomes
/// [`Rx::TransparentSplit`].
pub(crate) fn receive_transparent(
    stack: &mut Stack,
    ip: &IpPacket,
    packet: &[u8],
    meta: RxMeta,
) -> Rx {
    let dgram = &packet[ip.payload.clone()];
    let (src, dst, payload) = match wire::udp::parse(dgram) {
        Ok(v) => v,
        Err(e) => return stack.drop_packet(e.into()),
    };
    let (verify, size) = match meta.l4(wire::PROTO_UDP, ip.payload.start, 6) {
        Ok(v) => v,
        Err(reason) => return stack.drop_packet(reason),
    };
    if verify && !wire::udp::verify_checksum(ip.src, ip.dst, dgram) {
        return stack.drop_packet(DropReason::Checksum);
    }
    let (src, dst) = (SocketAddr::new(ip.src, src), SocketAddr::new(ip.dst, dst));
    let payload = ip.payload.start + payload.start..ip.payload.start + payload.end;
    if size == 0 || payload.len() <= usize::from(size) {
        return Rx::Transparent {
            src,
            dst,
            dscp: ip.dscp,
            payload,
        };
    }
    if payload.len().div_ceil(usize::from(size)) > MAX_USO_RX {
        return stack.drop_packet(DropReason::Malformed);
    }
    Rx::TransparentSplit {
        src,
        dst,
        dscp: ip.dscp,
        payload,
        size,
    }
}

