//! Bounded IPv4/IPv6 reassembly for transparent mode.
//!
//! One contiguous buffer per datagram plus a sorted list of received ranges. Limits: entries,
//! total buffered bytes, holes per datagram and a fixed timeout counted from the first fragment.
//! Overlapping fragments (exact duplicates included) kill the datagram (RFC 5722 / RFC 8200 §4.5,
//! Linux): its buffer is freed at once and a bufferless tombstone absorbs the rest of the
//! fragments until the timeout. When the table or the byte budget is exhausted the oldest datagram
//! is evicted silently, so a flood of first fragments cannot starve a burst that completes.
//! A timeout answers with ICMP Time Exceeded (code 1) only if fragment 0 arrived.
//!
//! Sans-I/O like the rest of the stack: the caller supplies `now`, polls
//! [`Reassembler::poll_timeout`] and drains [`Reassembler::poll_icmp`].

use std::collections::VecDeque;
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::ops::{Deref, Range};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::icmp_out::{IcmpEmit, IcmpOut, Reject};
use crate::tcp::output::Output;
use crate::wire::frag::{self, Fragment};
use crate::{
    DropReason, IcmpState, IovTransmit, MemoryBudget, MemoryReservation, Rx, SourceContext,
    Transmit,
};

/// Fixed bookkeeping charged per datagram next to its data, header and range storage.
const ENTRY_OVERHEAD: usize = 256;
/// Time Exceeded quotes waiting for `poll_icmp`; further ones are dropped.
const MAX_PENDING_ICMP: usize = 16;
/// Bytes of upper-layer header kept after the IP header in a Time Exceeded quote.
const QUOTE_L4: usize = 8;

#[derive(Clone, Copy, Debug)]
pub struct FragmentLimits {
    pub max_entries: usize,
    pub max_bytes: usize,
    /// Gaps a datagram may have (the open tail counts until the last fragment arrives).
    pub max_holes: usize,
    pub timeout: Duration,
}

impl Default for FragmentLimits {
    fn default() -> Self {
        FragmentLimits {
            max_entries: 64,
            max_bytes: 4 * 1024 * 1024,
            max_holes: 32,
            timeout: Duration::from_secs(30),
        }
    }
}

/// One IP datagram within its caller's exact ingress/realm identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FragmentIdentity {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub id: u32,
}

impl FragmentIdentity {
    fn from_fragment(fragment: &Fragment<'_>) -> Self {
        Self {
            src: fragment.src,
            dst: fragment.dst,
            proto: fragment.proto,
            id: fragment.id,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragmentInfo {
    pub identity: FragmentIdentity,
    pub original_ingress: Instant,
    /// Scoped to this reassembler; atomic datagrams have no retained incarnation.
    pub incarnation: Option<NonZeroU64>,
}

#[derive(Debug)]
pub struct ReassemblyReport {
    pub packet: Option<OwnedPacket>,
    pub fragment: FragmentInfo,
}

/// An affected assembly may retain a tombstone or timeout quote after rejection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("fragment reassembly rejected: {reason:?}")]
pub struct FragmentError {
    pub reason: DropReason,
    pub fragment: Option<FragmentInfo>,
}

impl From<DropReason> for FragmentError {
    fn from(reason: DropReason) -> Self {
        Self {
            reason,
            fragment: None,
        }
    }
}

/// Reassembled bytes whose capacity charge follows their lifetime, including beyond Stack drop.
#[derive(Debug)]
pub struct OwnedPacket {
    bytes: Box<[u8]>,
    fragment: FragmentInfo,
    completion_ingress: Instant,
    _reservation: Option<MemoryReservation>,
}

impl OwnedPacket {
    /// Maximum original ingress of the packet's underlying fragments, independent of service.
    pub fn completion_ingress(&self) -> Instant {
        self.completion_ingress
    }

    pub fn fragment_info(&self) -> FragmentInfo {
        self.fragment
    }

    /// Whether these retained bytes are funded by this exact shared budget.
    pub fn charged_to(&self, budget: &Arc<MemoryBudget>) -> bool {
        self._reservation
            .as_ref()
            .is_some_and(|reservation| reservation.belongs_to(budget))
    }
}

impl Deref for OwnedPacket {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl AsRef<[u8]> for OwnedPacket {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl AsMut<[u8]> for OwnedPacket {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
}

impl PartialEq for OwnedPacket {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for OwnedPacket {}

#[derive(Debug)]
pub(crate) enum Push {
    /// Stored (or absorbed by a tombstone); nothing to process yet.
    Pending(FragmentInfo),
    Complete(Reassembled),
    Dropped(DropReason),
}

/// A complete datagram as a normal IP packet that `wire::parse_ip` accepts.
#[derive(Debug)]
pub(crate) struct Reassembled {
    pub packet: OwnedPacket,
    pub source: Option<SourceContext>,
}

impl Reassembled {
    /// Re-expresses the result of processing [`Self::packet`] for the caller, who may only
    /// borrow from its own input: borrowed transparent UDP becomes the owned variant.
    pub(crate) fn wrap(self, rx: Rx) -> Rx {
        match rx {
            Rx::Transparent {
                src,
                dst,
                dscp,
                payload,
            } => Rx::TransparentOwned {
                src,
                dst,
                dscp,
                packet: self.packet,
                payload,
            },
            other => other,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct FragmentStats {
    pub completed: u64,
    pub overlaps: u64,
    pub timeouts: u64,
    pub evicted: u64,
    pub invalid: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    src: IpAddr,
    dst: IpAddr,
    id: u32,
    proto: u8,
    lineage: Option<NonZeroU64>,
}

impl Key {
    fn identity(self) -> FragmentIdentity {
        FragmentIdentity {
            src: self.src,
            dst: self.dst,
            proto: self.proto,
            id: self.id,
        }
    }
}

struct Live {
    data: Vec<u8>,
    /// Received `[start, end)` ranges: sorted, disjoint, adjacent ones merged.
    ranges: Vec<(usize, usize)>,
    /// Known once the last fragment arrived.
    total: Option<usize>,
    /// Fragment 0's headers as received.
    head: Vec<u8>,
    /// Bitset of received ECN codepoints, independent of fragment arrival order.
    ecn: u8,
}

impl Live {
    fn charge(&self) -> usize {
        ENTRY_OVERHEAD
            + self.data.capacity()
            + self.head.capacity()
            + self.ranges.capacity() * std::mem::size_of::<(usize, usize)>()
    }

    fn holes_after_insert(
        &self,
        count: usize,
        start: usize,
        end: usize,
        total: Option<usize>,
    ) -> usize {
        let leading = start != 0 && self.ranges.first().is_none_or(|r| r.0 != 0);
        let tail = self.ranges.last().map_or(end, |r| r.1.max(end));
        usize::from(leading) + count - 1 + usize::from(total != Some(tail))
    }

    #[cfg(any(test, feature = "fuzz-checks"))]
    fn holes(&self) -> usize {
        let mut holes = usize::from(self.ranges.first().is_some_and(|r| r.0 != 0));
        holes += self.ranges.len().saturating_sub(1);
        let tail = self.ranges.last().map_or(0, |r| r.1);
        holes + usize::from(self.total.is_none_or(|t| t != tail))
    }
}

struct Entry {
    key: Key,
    /// Kept on killed entries so their original lineage cannot be reclaimed early.
    source: Option<SourceContext>,
    created: Instant,
    latest_ingress: Instant,
    incarnation: NonZeroU64,
    /// `None` is a tombstone: the datagram died (overlap or inconsistency).
    live: Option<Live>,
    /// What `Reassembler::bytes` currently holds for this entry.
    charged: usize,
}

struct ExpiredQuote {
    bytes: Vec<u8>,
    source: Option<SourceContext>,
    fragment: FragmentInfo,
}

pub(crate) struct Reassembler {
    limits: FragmentLimits,
    /// Arrival order; age follows each datagram's earliest original ingress.
    entries: Vec<Entry>,
    bytes: usize,
    /// The process-wide budget `bytes` is also charged to (and refunded to on drop).
    budget: Option<Arc<MemoryBudget>>,
    /// Quotes of timed-out datagrams that had fragment 0.
    expired: VecDeque<ExpiredQuote>,
    last_incarnation: u64,
    pub(crate) stats: FragmentStats,
}

impl Reassembler {
    pub(crate) fn overhead_bound(limits: FragmentLimits) -> Option<usize> {
        crate::budget::collection_peak::<Entry>(limits.max_entries)?.checked_add(
            crate::budget::collection_peak::<ExpiredQuote>(MAX_PENDING_ICMP)?,
        )
    }

    pub(crate) fn scratch_bound(limits: FragmentLimits) -> Option<usize> {
        // Retain scratch for overlapping old and new range and packet allocations.
        crate::budget::collection_peak::<(usize, usize)>(limits.max_holes.checked_add(2)?)?
            .checked_add(
                usize::from(u16::MAX)
                    .checked_mul(2)?
                    .checked_add(crate::icmp_out::quote_limit(true) + 20)?,
            )
    }
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new(FragmentLimits::default())
    }
}

impl Drop for Reassembler {
    fn drop(&mut self) {
        self.entries.clear();
        self.expired.clear();
        self.shrink(self.bytes);
    }
}

impl Reassembler {
    pub(crate) fn new(limits: FragmentLimits) -> Reassembler {
        Reassembler {
            limits,
            entries: Vec::new(),
            bytes: 0,
            budget: None,
            expired: VecDeque::new(),
            last_incarnation: 0,
            stats: FragmentStats::default(),
        }
    }

    /// Also charges every buffered byte to `budget` (refunded as datagrams leave and on drop).
    pub(crate) fn with_budget(mut self, budget: Option<Arc<MemoryBudget>>) -> Self {
        debug_assert_eq!(self.bytes, 0);
        self.budget = budget;
        self
    }

    /// Charges `n` bytes to the shared budget and this table; `false` leaves both unchanged.
    fn grow(&mut self, n: usize) -> bool {
        if n == 0 {
            return true;
        }
        if self
            .bytes
            .checked_add(n)
            .is_none_or(|v| v > self.limits.max_bytes)
            || self.budget.as_ref().is_some_and(|b| !b.try_charge(n))
        {
            return false;
        }
        self.bytes += n;
        true
    }

    fn shrink(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        self.bytes -= n;
        if let Some(b) = &self.budget {
            b.refund(n);
        }
    }

    /// Feeds one decoded fragment after the stack applies its destination filter.
    pub(crate) fn push(
        &mut self,
        now: Instant,
        f: Fragment<'_>,
        source: Option<SourceContext>,
    ) -> Push {
        self.push_at(now, now, f, source)
    }

    pub(crate) fn push_for_dispatch_at(
        &mut self,
        ingress_at: Instant,
        service_at: Instant,
        fragment: Fragment<'_>,
    ) -> Result<ReassemblyReport, FragmentError> {
        let mut receipt = None;
        let pushed = self.push_at_inner(ingress_at, service_at, fragment, None, Some(&mut receipt));
        match pushed {
            Push::Complete(complete) => Ok(ReassemblyReport {
                fragment: complete.packet.fragment,
                packet: Some(complete.packet),
            }),
            Push::Pending(fragment) => Ok(ReassemblyReport {
                packet: None,
                fragment,
            }),
            Push::Dropped(reason) => Err(FragmentError {
                reason,
                fragment: receipt,
            }),
        }
    }

    pub(crate) fn retains_fragment(&self, fragment: FragmentInfo) -> bool {
        let Some(incarnation) = fragment.incarnation else {
            return false;
        };
        self.entries
            .iter()
            .any(|entry| entry.incarnation == incarnation)
            || self
                .expired
                .iter()
                .any(|quote| quote.fragment.incarnation == Some(incarnation))
    }

    pub(crate) fn push_at(
        &mut self,
        ingress_at: Instant,
        service_at: Instant,
        f: Fragment<'_>,
        source: Option<SourceContext>,
    ) -> Push {
        self.push_at_inner(ingress_at, service_at, f, source, None)
    }

    fn push_at_inner(
        &mut self,
        ingress_at: Instant,
        service_at: Instant,
        f: Fragment<'_>,
        source: Option<SourceContext>,
        mut receipt: Option<&mut Option<FragmentInfo>>,
    ) -> Push {
        let end = f.offset + f.data.len();
        if f.data.is_empty() || (f.more && !f.data.len().is_multiple_of(8)) || end > f.max_total() {
            self.stats.invalid += 1;
            return Push::Dropped(DropReason::Malformed);
        }
        if !f.more && f.offset == 0 {
            // RFC 6946: an atomic fragment is a whole datagram carrying a useless header.
            let fragment = FragmentInfo {
                identity: FragmentIdentity::from_fragment(&f),
                original_ingress: ingress_at,
                incarnation: None,
            };
            if let Some(receipt) = receipt.as_deref_mut() {
                *receipt = Some(fragment);
            }
            return self.finish(
                f.head,
                f.data,
                f.is_v6(),
                false,
                source,
                (fragment, ingress_at),
            );
        }
        let key = Key {
            src: f.src,
            dst: f.dst,
            id: f.id,
            proto: f.proto,
            lineage: source.map(|source| source.lineage),
        };
        let idx = match self.entries.iter().position(|e| e.key == key) {
            Some(i) => {
                self.entries[i].created = self.entries[i].created.min(ingress_at);
                self.entries[i].latest_ingress = self.entries[i].latest_ingress.max(ingress_at);
                if let Some(receipt) = receipt.as_deref_mut() {
                    *receipt = Some(FragmentInfo {
                        identity: self.entries[i].key.identity(),
                        original_ingress: self.entries[i].created,
                        incarnation: Some(self.entries[i].incarnation),
                    });
                }
                if service_at >= self.entries[i].created + self.limits.timeout {
                    self.expire(service_at);
                    if service_at < ingress_at + self.limits.timeout {
                        return self.push_at_inner(ingress_at, service_at, f, source, receipt);
                    }
                    return Push::Dropped(DropReason::Fragment);
                }
                i
            }
            None => {
                if service_at >= ingress_at + self.limits.timeout {
                    return Push::Dropped(DropReason::Fragment);
                }
                let Some(incarnation) = self
                    .last_incarnation
                    .checked_add(1)
                    .and_then(NonZeroU64::new)
                else {
                    return Push::Dropped(DropReason::Capacity);
                };
                self.expire(service_at);
                if self.limits.max_entries == 0 {
                    return Push::Dropped(DropReason::Capacity);
                }
                if self.entries.len() >= self.limits.max_entries {
                    self.evict_oldest(None);
                }
                while !self.grow(ENTRY_OVERHEAD) {
                    if self.entries.is_empty() {
                        return Push::Dropped(DropReason::Capacity);
                    }
                    self.evict_oldest(None);
                }
                self.entries.push(Entry {
                    key,
                    source,
                    created: ingress_at,
                    latest_ingress: ingress_at,
                    incarnation,
                    live: Some(Live {
                        data: Vec::new(),
                        ranges: Vec::new(),
                        total: None,
                        head: Vec::new(),
                        ecn: 0,
                    }),
                    charged: ENTRY_OVERHEAD,
                });
                self.last_incarnation = incarnation.get();
                if let Some(receipt) = receipt {
                    *receipt = Some(FragmentInfo {
                        identity: key.identity(),
                        original_ingress: ingress_at,
                        incarnation: Some(incarnation),
                    });
                }
                self.entries.len() - 1
            }
        };
        if self.entries[idx].live.is_none() {
            return Push::Dropped(DropReason::Fragment);
        }
        if self.entries[idx].source != source {
            self.stats.invalid += 1;
            self.kill(idx);
            return Push::Dropped(DropReason::Fragment);
        }
        let fragment = FragmentInfo {
            identity: self.entries[idx].key.identity(),
            original_ingress: self.entries[idx].created,
            incarnation: Some(self.entries[idx].incarnation),
        };
        match self.store(idx, &f, end) {
            Ok(None) => Push::Pending(fragment),
            Ok(Some(done)) => done,
            Err(()) => Push::Dropped(DropReason::Fragment),
        }
    }

    /// `Err` means the datagram was killed (and is now a tombstone or gone).
    fn store(&mut self, idx: usize, f: &Fragment<'_>, end: usize) -> Result<Option<Push>, ()> {
        let live = self.entries[idx].live.as_ref().expect("live entry");
        let at = live.ranges.partition_point(|r| r.1 <= f.offset);
        let overlaps = live.ranges.get(at).is_some_and(|r| r.0 < end);
        let beyond_total = live.total.is_some_and(|t| end > t || (!f.more && end != t));
        let before_data = !f.more && live.ranges.last().is_some_and(|r| r.1 > end);
        let ecn = live.ecn | (1 << f.ecn());
        // RFC 3168 §5.3; like Linux, reject every Not-ECT/ECN-capable mixture.
        let invalid_ecn = ecn & 1 != 0 && ecn != 1;
        if overlaps || beyond_total || before_data || invalid_ecn {
            if overlaps {
                self.stats.overlaps += 1;
            } else {
                self.stats.invalid += 1;
            }
            self.kill(idx);
            return Err(());
        }
        let total = if f.more { live.total } else { Some(end) };
        let join_left = at > 0 && live.ranges[at - 1].1 == f.offset;
        let join_right = live.ranges.get(at).is_some_and(|r| r.0 == end);
        let count = live.ranges.len() + 1 - usize::from(join_left) - usize::from(join_right);
        if live.holes_after_insert(count, f.offset, end, total) > self.limits.max_holes {
            self.stats.invalid += 1;
            self.kill(idx);
            return Err(());
        }
        let head = if f.offset == 0 {
            f.head.len()
        } else {
            live.head.capacity()
        };
        let range_capacity = live.ranges.capacity().max(count);
        let metadata = ENTRY_OVERHEAD + head + range_capacity * size_of::<(usize, usize)>();
        let ceiling = total.unwrap_or(usize::from(u16::MAX));
        let exact = live.data.capacity().min(ceiling).max(end);
        let mut capacity = if end > live.data.capacity() {
            end.max(4096).next_power_of_two().min(ceiling)
        } else {
            exact
        };
        let old_charge = self.entries[idx].charged;
        let mut idx = idx;
        while !self.grow((metadata + capacity).saturating_sub(old_charge)) {
            if capacity > exact {
                capacity = exact;
                continue;
            }
            let key = self.entries[idx].key;
            if self.entries.len() == 1 {
                self.stats.invalid += 1;
                self.kill(idx);
                return Err(());
            }
            self.evict_oldest(Some(key));
            idx = self
                .entries
                .iter()
                .position(|e| e.key == key)
                .expect("kept");
        }
        let charge = metadata + capacity;
        let entry = &mut self.entries[idx];
        let live = entry.live.as_mut().expect("live entry");
        if capacity > live.data.capacity() {
            live.data.reserve_exact(capacity - live.data.len());
        }
        live.data.resize(live.data.len().max(end), 0);
        if live.data.capacity() > capacity {
            // The final extent can retire geometric slack before the completion is funded.
            let len = live.data.len();
            live.data.resize(capacity, 0);
            live.data = std::mem::take(&mut live.data).into_boxed_slice().into_vec();
            live.data.truncate(len);
        }
        live.data[f.offset..end].copy_from_slice(f.data);
        if count > live.ranges.capacity() {
            live.ranges.reserve_exact(count - live.ranges.len());
        }
        insert_range(&mut live.ranges, at, f.offset, end, join_left, join_right);
        if live.ranges.capacity() > range_capacity {
            live.ranges = std::mem::take(&mut live.ranges)
                .into_boxed_slice()
                .into_vec();
        }
        live.total = total;
        live.ecn = ecn;
        if f.offset == 0 {
            live.head = f.head.to_vec();
        }
        debug_assert_eq!(charge, live.charge());
        entry.charged = charge;
        let complete = live.total == Some(live.data.len())
            && live.ranges.len() == 1
            && live.ranges[0] == (0, live.data.len());
        if charge < old_charge {
            self.shrink(old_charge - charge);
        }
        if complete {
            let entry = self.entries.remove(idx);
            let charged = entry.charged;
            let live = entry.live.expect("live entry");
            let result = self.finish(
                &live.head,
                &live.data,
                f.is_v6(),
                live.ecn & (1 << 3) != 0,
                entry.source,
                (
                    FragmentInfo {
                        identity: entry.key.identity(),
                        original_ingress: entry.created,
                        incarnation: Some(entry.incarnation),
                    },
                    entry.latest_ingress,
                ),
            );
            drop(live);
            self.shrink(charged);
            return Ok(Some(result));
        }
        Ok(None)
    }

    fn finish(
        &mut self,
        head: &[u8],
        data: &[u8],
        v6: bool,
        ce: bool,
        source: Option<SourceContext>,
        (fragment, completion_ingress): (FragmentInfo, Instant),
    ) -> Push {
        let Some(len) = frag::reassembled_len(head.len(), v6, data.len()) else {
            self.stats.invalid += 1;
            return Push::Dropped(DropReason::Fragment);
        };
        let reservation = match &self.budget {
            Some(budget) => match budget.reserve(len) {
                Some(reservation) => Some(reservation),
                None => return Push::Dropped(DropReason::Capacity),
            },
            None => None,
        };
        let Some(bytes) = frag::seal_packet(head, v6, data, ce) else {
            self.stats.invalid += 1;
            return Push::Dropped(DropReason::Fragment);
        };
        debug_assert_eq!(bytes.len(), len);
        self.stats.completed += 1;
        Push::Complete(Reassembled {
            source,
            packet: OwnedPacket {
                bytes,
                fragment,
                completion_ingress,
                _reservation: reservation,
            },
        })
    }

    /// Frees the buffer; the entry stays as a tombstone until its timeout.
    fn kill(&mut self, idx: usize) {
        let entry = &mut self.entries[idx];
        entry.live = None;
        let freed = entry.charged - ENTRY_OVERHEAD;
        entry.charged = ENTRY_OVERHEAD;
        self.shrink(freed);
    }

    /// Silently evicts the oldest entry other than `keep`.
    fn evict_oldest(&mut self, keep: Option<Key>) {
        let Some((i, _)) = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| Some(entry.key) != keep)
            .min_by_key(|(_, entry)| entry.created)
        else {
            return;
        };
        let entry = self.entries.remove(i);
        let charged = entry.charged;
        drop(entry);
        self.shrink(charged);
        self.stats.evicted += 1;
    }

    /// Earliest instant [`Self::expire`] has work.
    pub(crate) fn poll_timeout(&self) -> Option<Instant> {
        self.entries
            .iter()
            .map(|e| e.created + self.limits.timeout)
            .min()
    }

    pub(crate) fn is_quiescent(&self) -> bool {
        self.entries.is_empty() && self.expired.is_empty()
    }

    pub(crate) fn obligation_bound(&self) -> usize {
        self.limits.max_entries.saturating_add(MAX_PENDING_ICMP)
    }

    pub(crate) fn obligations(&self) -> impl Iterator<Item = (IpAddr, IpAddr, u8)> + Clone + '_ {
        self.entries
            .iter()
            .filter(|entry| entry.live.is_some())
            .map(|entry| (entry.key.src, entry.key.dst, entry.key.proto))
            .chain(self.expired.iter().filter_map(|quote| {
                crate::icmp_out::quote_metadata(&quote.bytes)
                    .map(|quote| (quote.source, quote.destination, quote.protocol))
            }))
    }

    pub(crate) fn retains_source_output_with_lineage(&self, lineage: NonZeroU64) -> bool {
        self.expired
            .iter()
            .any(|quote| quote.source.is_some_and(|source| source.lineage == lineage))
    }

    pub(crate) fn visit_retained_source_contexts(&self, mut visit: impl FnMut(SourceContext)) {
        for source in self
            .entries
            .iter()
            .filter_map(|entry| entry.source)
            .chain(self.expired.iter().filter_map(|quote| quote.source))
        {
            visit(source);
        }
    }

    /// Drops datagrams older than the timeout; those with fragment 0 queue an ICMP quote.
    pub(crate) fn expire(&mut self, now: Instant) {
        let timeout = self.limits.timeout;
        let mut i = 0;
        while i < self.entries.len() {
            if self.entries[i].created + timeout > now {
                i += 1;
                continue;
            }
            let entry = self.entries.remove(i);
            let mut retained = 0;
            self.stats.timeouts += 1;
            if let Some(live) = entry.live
                && !live.head.is_empty()
                && self.expired.len() < MAX_PENDING_ICMP
            {
                let cap = crate::icmp_out::quote_limit(entry.key.src.is_ipv6());
                let prefix = live
                    .ranges
                    .first()
                    .filter(|range| range.0 == 0)
                    .map_or(0, |range| range.1);
                let l4 = QUOTE_L4
                    .min(live.data.len())
                    .min(prefix)
                    .min(cap.saturating_sub(live.head.len()));
                let mut quote = live.head;
                quote.truncate(cap);
                quote.extend_from_slice(&live.data[..l4]);
                let quote = quote.into_boxed_slice().into_vec();
                retained = quote.capacity();
                self.expired.push_back(ExpiredQuote {
                    bytes: quote,
                    source: entry.source,
                    fragment: FragmentInfo {
                        identity: entry.key.identity(),
                        original_ingress: entry.created,
                        incarnation: Some(entry.incarnation),
                    },
                });
            }
            self.shrink(entry.charged - retained);
        }
    }

    /// Emits queued Time Exceeded errors, one packet per call.
    pub(crate) fn poll_icmp(
        &mut self,
        now: Instant,
        icmp: &mut IcmpOut,
        out: &mut [u8],
        tx: &mut Transmit,
    ) -> Output {
        self.poll_icmp_with_fragment(now, icmp, out, tx).0
    }

    pub(crate) fn poll_icmp_with_fragment(
        &mut self,
        now: Instant,
        icmp: &mut IcmpOut,
        out: &mut [u8],
        tx: &mut Transmit,
    ) -> (Output, Option<FragmentInfo>) {
        while let Some(quote) = self.expired.front() {
            let result = icmp.emit(now, Reject::TimeExceeded, &quote.bytes, out);
            if result == IcmpEmit::TooSmall {
                return (Output::Blocked, None);
            }
            let (source, fragment) = self.release_expired();
            if let IcmpEmit::Sent(n) = result {
                tx.source = source;
                return (Output::Sent(n), Some(fragment));
            }
        }
        (Output::None, None)
    }

    pub(crate) fn poll_icmp_iov<E>(
        &mut self,
        now: Instant,
        icmp: &mut IcmpState,
        max_len: usize,
        emit: &mut impl FnMut(&[u8], &[&[u8]], Transmit) -> Result<(), E>,
    ) -> Result<(IovTransmit, Option<FragmentInfo>), E> {
        let Some(quote) = self.expired.front() else {
            return Ok((IovTransmit::Idle, None));
        };
        let mut tx = Transmit {
            source: quote.source,
            ..Transmit::plain(0)
        };
        match icmp.emit_iov(now, Reject::TimeExceeded, &quote.bytes, max_len, tx, emit)? {
            Some(IcmpEmit::Sent(n)) => {
                let (_, fragment) = self.release_expired();
                tx.len = n;
                Ok((IovTransmit::Packet(tx), Some(fragment)))
            }
            Some(IcmpEmit::TooSmall) => Ok((IovTransmit::BufferTooSmall, None)),
            Some(IcmpEmit::Suppressed | IcmpEmit::RateLimited) => {
                self.release_expired();
                Ok((IovTransmit::Progress, None))
            }
            None => Ok((IovTransmit::Progress, None)),
        }
    }

    fn release_expired(&mut self) -> (Option<SourceContext>, FragmentInfo) {
        let quote = self.expired.pop_front().expect("front");
        let charged = quote.bytes.capacity();
        let result = (quote.source, quote.fragment);
        drop(quote);
        self.shrink(charged);
        result
    }

    pub(crate) fn pending_icmp(&self) -> bool {
        !self.expired.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// Recounts the charge and checks the limits and range invariants.
    #[cfg(any(test, feature = "fuzz-checks"))]
    pub(crate) fn check(&self) {
        assert!(std::mem::size_of::<Entry>() <= ENTRY_OVERHEAD);
        assert!(self.entries.len() <= self.limits.max_entries);
        assert!(self.bytes <= self.limits.max_bytes);
        assert!(self.expired.len() <= MAX_PENDING_ICMP);
        for (index, quote) in self.expired.iter().enumerate() {
            let incarnation = quote
                .fragment
                .incarnation
                .expect("only retained entries time out");
            assert!(incarnation.get() <= self.last_incarnation);
            assert!(
                self.entries
                    .iter()
                    .all(|entry| entry.incarnation != incarnation)
            );
            assert!(
                self.expired
                    .iter()
                    .skip(index + 1)
                    .all(|other| other.fragment.incarnation != Some(incarnation))
            );
        }
        let mut sum = self
            .expired
            .iter()
            .map(|quote| quote.bytes.capacity())
            .sum::<usize>();
        for (index, e) in self.entries.iter().enumerate() {
            assert!(e.created <= e.latest_ingress);
            assert!(e.incarnation.get() <= self.last_incarnation);
            assert!(
                self.entries
                    .iter()
                    .skip(index + 1)
                    .all(|other| other.incarnation != e.incarnation)
            );
            assert_eq!(e.key.lineage, e.source.map(|source| source.lineage));
            let expect = e.live.as_ref().map_or(ENTRY_OVERHEAD, Live::charge);
            assert_eq!(e.charged, expect);
            sum += e.charged;
            if let Some(l) = &e.live {
                assert!(l.ecn != 0 && l.ecn <= 15 && (l.ecn == 1 || l.ecn & 1 == 0));
                assert!(l.holes() <= self.limits.max_holes);
                assert!(l.ranges.windows(2).all(|w| w[0].1 < w[1].0));
                assert_eq!(l.ranges.last().map_or(0, |r| r.1), l.data.len());
            }
        }
        assert_eq!(sum, self.bytes);
    }

    #[cfg(any(test, feature = "fuzz-checks"))]
    pub(crate) fn assert_idle(&self) {
        self.check();
        assert!(self.entries.is_empty() && self.expired.is_empty() && self.bytes == 0);
    }
}

/// Inserts `[start, end)` at position `at`, merging touching neighbours.
fn insert_range(
    ranges: &mut Vec<(usize, usize)>,
    at: usize,
    start: usize,
    end: usize,
    join_prev: bool,
    join_next: bool,
) {
    match (join_prev, join_next) {
        (true, true) => {
            ranges[at - 1].1 = ranges[at].1;
            ranges.remove(at);
        }
        (true, false) => ranges[at - 1].1 = end,
        (false, true) => ranges[at].0 = start,
        (false, false) => ranges.insert(at, (start, end)),
    }
}

#[allow(unused)]
fn _range_type(_: Range<usize>) {}

