//! Ordered send descriptors and incremental scoreboard counters.

use std::collections::VecDeque;
use std::time::Duration;

use super::{Room, seq};

pub const SACKED: u8 = 1;
pub const LOST: u8 = 2;
pub const RETRANS: u8 = 4;
pub const FIN: u8 = 8;
pub const EVER_RETRANS: u8 = 16;
/// The delivery-rate sample taken from this segment is app-limited (draft-cheng-iccrg §3.3).
pub const APP_LIMITED: u8 = 32;

/// All three timestamps count nanoseconds from the stack epoch, including zero.
#[derive(Clone, Copy, Debug, Default)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct Descriptor {
    pub end_seq: u32,
    pub xmit_ts: u64,
    pub flags: u8,
    pub delivered: u64,
    pub delivered_ts: u64,
    pub first_tx_ts: u64,
    /// Pipe immediately after this wire segment, even inside a TSO run.
    pub tx_in_flight: u32,
    pub lost: u32,
}

/// Snapshot at the instant a transmission leaves the pipe, before a retransmit
/// replaces its delivery history. `lost` includes this mark, not the rest of the scan.
pub struct Lost<'a> {
    pub packet: &'a Descriptor,
    pub size: u32,
    pub lost: u32,
}

fn record_loss(total: &mut u32, packet: &Descriptor, size: u32, mut notify: impl FnMut(Lost<'_>)) {
    *total = total.wrapping_add(size);
    notify(Lost {
        packet,
        size,
        lost: total.wrapping_sub(packet.lost),
    });
}

pub const FLOOR_SLOTS: usize = 16;
pub const FLOOR_BYTES: usize = FLOOR_SLOTS * std::mem::size_of::<Descriptor>();

/// What a single ACK delivered, gathered across the cumulative ACK and every SACK block.
#[derive(Debug)]
pub struct Acked {
    pub now: u64,
    pub min_rtt: Duration,
    /// Newly delivered bytes (cumulative plus SACK).
    pub delivered: u32,
    rtt_xmit_ts: Option<u64>,
    /// Rate-sample source: the newly delivered segment sent last.
    pub sample: Option<Descriptor>,
    /// The most recently transmitted newly delivered segment that RACK may trust.
    pub newest: Option<Newest>,
    /// End of the newest never-retransmitted segment delivered (F-RTO step 3).
    pub orig_end: Option<u32>,
    /// A never-retransmitted segment below the highest SACK arrived: reordering, not loss.
    pub reordered: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Newest {
    pub xmit_ts: u64,
    pub end_seq: u32,
}

impl Descriptor {
    fn newer_than(&self, ts: u64, end: u32) -> bool {
        self.xmit_ts > ts || (self.xmit_ts == ts && seq::gt(self.end_seq, end))
    }
}

impl Acked {
    pub fn new(now: u64, min_rtt: Duration) -> Acked {
        Acked {
            now,
            min_rtt,
            delivered: 0,
            rtt_xmit_ts: None,
            sample: None,
            newest: None,
            orig_end: None,
            reordered: false,
        }
    }

    /// Karn-safe sample from the last eligible segment of this cumulative ACK.
    pub fn rtt(&self) -> Option<Duration> {
        self.rtt_xmit_ts.map(|ts| {
            #[cfg(test)]
            tests::RTT_SUBTRACTIONS.set(tests::RTT_SUBTRACTIONS.get() + 1);
            Duration::from_nanos(self.now.saturating_sub(ts))
        })
    }

    /// `n` bytes of `d` were newly delivered; `complete` means all of it.
    fn deliver(
        &mut self,
        d: &Descriptor,
        n: u32,
        complete: bool,
        below_highest_sack: bool,
        cum: bool,
    ) {
        self.delivered += n;
        // A partial ACK delivers bytes too, but cannot advance RACK or give an RTT.
        if self
            .sample
            .as_ref()
            .is_none_or(|v| d.newer_than(v.xmit_ts, v.end_seq))
        {
            self.sample = Some(*d);
        }
        if !complete {
            return;
        }
        let retransmitted = d.flags & EVER_RETRANS != 0;
        if !retransmitted {
            self.reordered |= below_highest_sack;
            if cum {
                self.orig_end = Some(self.orig_end.map_or(d.end_seq, |e| seq::max(e, d.end_seq)));
                self.rtt_xmit_ts = Some(d.xmit_ts);
            }
        }
        // A retransmission acknowledged sooner than the minimum RTT answers the original.
        let ambiguous = retransmitted
            && Duration::from_nanos(self.now.saturating_sub(d.xmit_ts)) < self.min_rtt;
        if !ambiguous
            && self
                .newest
                .is_none_or(|v| d.newer_than(v.xmit_ts, v.end_seq))
        {
            self.newest = Some(Newest {
                xmit_ts: d.xmit_ts,
                end_seq: d.end_seq,
            });
        }
    }
}

/// Remembered fully-SACKed spans (see [`Sent::sack`]).
const RUNS: usize = 4;

/// Spans `[lo, hi)` known to be entirely SACKed, so the blocks a peer repeats on every ACK are
/// not walked again; `lo == hi` marks an empty entry. Boxed: a flow without SACK pays a pointer.
#[derive(Default)]
struct Runs {
    spans: [(u32, u32); RUNS],
    next: usize,
    /// Descriptors `sack` has visited; lets tests assert that repeated blocks cost O(1).
    #[cfg(test)]
    scanned: usize,
}

pub struct Sent {
    pub queue: VecDeque<Descriptor>,
    pub start: u32,
    pub outstanding: u32,
    pub sacked: u32,
    pub lost: u32,
    /// Cumulative bytes declared lost, modulo 2^32. Unlike `lost`, ACK and undo never debit it.
    pub total_lost: u32,
    pub retrans: u32,
    pub highest_sacked: u32,
    pub(super) retrans_cursor: u32,
    capacity_charged: usize,
    runs: Option<Box<Runs>>,
}

impl Sent {
    pub(super) fn overhead_bound() -> usize {
        std::mem::size_of::<Runs>()
    }

    pub fn new(start: u32) -> Sent {
        Sent {
            queue: VecDeque::new(),
            start,
            outstanding: 0,
            sacked: 0,
            lost: 0,
            total_lost: 0,
            retrans: 0,
            highest_sacked: start,
            retrans_cursor: start,
            capacity_charged: 0,
            runs: None,
        }
    }

    pub(super) fn ensure_room(&mut self, pool: &mut super::ring::Pool, extra: usize) -> Room {
        if self.queue.len() + extra <= self.queue.capacity() {
            return Room::Ready;
        }
        let old = self.capacity_charged;
        let new = self
            .queue
            .capacity()
            .saturating_mul(2)
            .max(FLOOR_SLOTS)
            .max(self.queue.len() + extra);
        let size = std::mem::size_of::<Descriptor>();
        let shared_extra =
            (new.saturating_sub(FLOOR_SLOTS) - old.saturating_sub(FLOOR_SLOTS)) * size;
        if !pool.reserve_bytes(shared_extra) {
            return Room::Refused;
        }
        self.queue.reserve_exact(new - self.queue.len());
        debug_assert_eq!(self.queue.capacity(), new);
        pool.metadata_grow((new - old) * size);
        self.capacity_charged = new;
        Room::Grew
    }

    /// Nothing in flight: give the storage back, floor included. The floor is reserved at
    /// admission, so regrowing to it later cannot fail; it just must not stay resident per idle flow.
    pub fn shrink_idle(&mut self, pool: &mut super::ring::Pool) {
        if self.queue.is_empty() && self.capacity_charged != 0 {
            self.release(pool);
            self.check();
        }
    }

    pub fn release(&mut self, pool: &mut super::ring::Pool) {
        let size = std::mem::size_of::<Descriptor>();
        self.queue = VecDeque::new();
        self.runs = None;
        pool.release_bytes(self.capacity_charged.saturating_sub(FLOOR_SLOTS) * size);
        pool.metadata_shrink(self.capacity_charged * size);
        self.capacity_charged = 0;
    }

    pub fn pipe(&self) -> u32 {
        self.outstanding
            .saturating_sub(self.sacked)
            .saturating_sub(self.lost)
            .saturating_add(self.retrans)
    }

    #[inline]
    pub fn push(&mut self, d: Descriptor) {
        let prev = self.queue.back().map_or(self.start, |d| d.end_seq);
        self.outstanding += d.end_seq.wrapping_sub(prev);
        self.queue.push_back(d);
        self.check();
    }

    /// Start sequence of descriptor `i`.
    pub fn start_of(&self, i: usize) -> u32 {
        if i == 0 {
            self.start
        } else {
            self.queue[i - 1].end_seq
        }
    }

    /// Index of the descriptor ending exactly at `end`.
    pub fn find_end(&self, end: u32) -> Option<usize> {
        let i = self.queue.partition_point(|d| seq::lt(d.end_seq, end));
        (i < self.queue.len() && self.queue[i].end_seq == end).then_some(i)
    }

    fn remove_flags(&mut self, flags: u8, n: u32) {
        if flags & SACKED != 0 {
            self.sacked -= n;
        }
        if flags & LOST != 0 {
            self.lost -= n;
        }
        if flags & RETRANS != 0 {
            self.retrans -= n;
        }
    }

    /// Cumulative ACK: frees descriptors and reports what became newly delivered.
    pub fn ack(&mut self, ack: u32, acked: &mut Acked) {
        while let Some(front) = self.queue.front() {
            if !seq::lt(self.start, ack) {
                break;
            }
            let end = seq::min(front.end_seq, ack);
            let n = end.wrapping_sub(self.start);
            let flags = front.flags;
            let complete = end == front.end_seq;
            if flags & SACKED == 0 {
                let below = seq::lt(front.end_seq, self.highest_sacked);
                acked.deliver(front, n, complete, below, true);
            }
            self.remove_flags(flags, n);
            self.outstanding -= n;
            self.start = end;
            if complete {
                self.queue.pop_front();
            } else {
                break;
            }
        }
        if seq::lt(self.highest_sacked, self.start) {
            self.highest_sacked = self.start;
        }
        if seq::lt(self.retrans_cursor, self.start) {
            self.retrans_cursor = self.start;
        }
        if let Some(runs) = &mut self.runs {
            for run in runs.spans.iter_mut().filter(|r| r.0 != r.1) {
                if seq::le(run.1, self.start) {
                    *run = (0, 0);
                } else if seq::lt(run.0, self.start) {
                    run.0 = self.start;
                }
            }
        }
        self.check();
    }

    /// Partially covered descriptors stay unsacked (SACK is allowed to renege). Blocks must be
    /// applied in ascending order so that only genuinely late segments look reordered.
    pub fn sack(&mut self, left: u32, right: u32, snd_nxt: u32, acked: &mut Acked) {
        if !seq::lt(left, right) || seq::gt(right, snd_nxt) || seq::le(right, self.start) {
            return;
        }
        // Skip what an earlier ACK already SACKed: peers repeat their blocks on every ACK, and
        // walking a wide one each time would cost O(outstanding) per ACK.
        // Nothing below `start` is queued, and a block reaching under it must still find its run.
        let mut from = seq::max(left, self.start);
        let mut run_lo = None;
        while let Some(&(lo, hi)) = self.runs.as_ref().and_then(|runs| {
            runs.spans
                .iter()
                .find(|r| seq::le(r.0, from) && seq::lt(from, r.1))
        }) {
            run_lo.get_or_insert(lo);
            from = hi;
        }
        if seq::ge(from, right) {
            return;
        }
        let highest = self.highest_sacked;
        let mut i = self.queue.partition_point(|d| seq::le(d.end_seq, from));
        let mut start = self.start_of(i);
        #[cfg(test)]
        let first = i;
        let mut run_end = from;
        while i < self.queue.len() {
            let d = &mut self.queue[i];
            if seq::gt(d.end_seq, right) {
                break;
            }
            let n = d.end_seq.wrapping_sub(start);
            if seq::ge(start, from) && d.flags & SACKED == 0 {
                self.sacked += n;
                if d.flags & LOST != 0 {
                    self.lost -= n;
                }
                if d.flags & RETRANS != 0 {
                    self.retrans -= n;
                }
                acked.deliver(d, n, true, seq::lt(d.end_seq, highest), false);
                d.flags = (d.flags | SACKED) & !(LOST | RETRANS);
                self.highest_sacked = seq::max(self.highest_sacked, d.end_seq);
            }
            if d.flags & SACKED != 0 {
                run_lo.get_or_insert(start);
                run_end = d.end_seq;
            } else {
                run_lo = None;
            }
            start = d.end_seq;
            i += 1;
        }
        #[cfg(test)]
        {
            self.runs.get_or_insert_default().scanned += i - first;
        }
        if let Some(lo) = run_lo
            && seq::lt(lo, run_end)
        {
            let runs = self.runs.get_or_insert_default();
            for run in &mut runs.spans {
                if seq::ge(run.0, lo) && seq::le(run.1, run_end) {
                    *run = (0, 0);
                }
            }
            let slot = runs
                .spans
                .iter()
                .position(|r| r.0 == r.1)
                .unwrap_or_else(|| {
                    runs.next = (runs.next + 1) % RUNS;
                    runs.next
                });
            runs.spans[slot] = (lo, run_end);
        }
        self.check();
    }

    pub fn mark_lost_index(&mut self, i: usize, notify: impl FnMut(Lost<'_>)) {
        let start = self.start_of(i);
        let d = &mut self.queue[i];
        if d.flags & (SACKED | LOST) == 0 {
            let n = d.end_seq.wrapping_sub(start);
            record_loss(&mut self.total_lost, d, n, notify);
            self.lost += n;
            d.flags |= LOST;
            self.retrans_cursor = seq::min(self.retrans_cursor, start);
        }
    }

    /// A retransmission is presumed lost: it must be sent again.
    pub fn mark_retransmission_lost(&mut self, i: usize, notify: impl FnMut(Lost<'_>)) {
        let start = self.start_of(i);
        let d = &mut self.queue[i];
        debug_assert!(d.flags & (RETRANS | SACKED) == RETRANS);
        let n = d.end_seq.wrapping_sub(start);
        record_loss(&mut self.total_lost, d, n, notify);
        self.requeue(i, start, n);
    }

    // A repair may be needed without a congestion signal (e.g. a smaller PMTU).
    fn requeue(&mut self, i: usize, start: u32, n: u32) {
        let d = &mut self.queue[i];
        if d.flags & RETRANS != 0 {
            self.retrans -= n;
        }
        if d.flags & LOST == 0 {
            self.lost += n;
        }
        d.flags = (d.flags | LOST) & !RETRANS;
        self.retrans_cursor = seq::min(self.retrans_cursor, start);
    }

    pub fn mark_first_lost(&mut self, notify: impl FnMut(Lost<'_>)) {
        if !self.queue.is_empty() {
            self.mark_lost_index(0, notify);
        }
        self.check();
    }

    /// Retransmission timeout: every unSACKed segment is lost. SACKed data stays delivered (Linux
    /// `tcp_timeout_mark_lost`) unless the head is SACKed yet unacknowledged: that is reneging, and
    /// then no SACK state is trusted.
    pub fn mark_all_lost(&mut self, mut notify: impl FnMut(Lost<'_>)) {
        let renege = self.queue.front().is_some_and(|d| d.flags & SACKED != 0);
        self.lost = 0;
        self.retrans = 0;
        let mut start = self.start;
        for d in &mut self.queue {
            if renege {
                d.flags &= !SACKED;
            }
            if d.flags & SACKED == 0 {
                let n = d.end_seq.wrapping_sub(start);
                if d.flags & (LOST | RETRANS) != LOST {
                    record_loss(&mut self.total_lost, d, n, &mut notify);
                }
                d.flags = (d.flags & !RETRANS) | LOST;
                self.lost += n;
            }
            start = d.end_seq;
        }
        if renege {
            self.sacked = 0;
            self.highest_sacked = self.start;
            self.runs = None;
        }
        self.retrans_cursor = self.start;
        self.check();
    }

    /// Undo of a spurious loss event: nothing is lost any more, retransmissions stay in flight.
    pub fn unmark_lost(&mut self) {
        for d in &mut self.queue {
            d.flags &= !LOST;
        }
        self.lost = 0;
        self.check();
    }

    /// Re-segment oversized originals and retransmissions, not SACKed data.
    pub fn pmtu_changed(&mut self, cap: u32) {
        let mut start = self.start;
        for i in 0..self.queue.len() {
            let d = &self.queue[i];
            let end = d.end_seq;
            let len = end.wrapping_sub(start);
            if len > cap && d.flags & SACKED == 0 {
                self.requeue(i, start, len);
            }
            start = end;
        }
        self.check();
    }

    pub(super) fn scan_retransmit(
        &self,
        payload_allowed: bool,
        cursor: &mut u32,
    ) -> Option<(usize, u32, u32, bool)> {
        // Every candidate is counted in `lost`; a flow without loss skips the scan.
        if self.lost == 0 {
            return None;
        }
        let mut i = self.queue.partition_point(|d| seq::le(d.end_seq, *cursor));
        let mut start = self.start_of(i);
        while i < self.queue.len() {
            let d = &self.queue[i];
            if d.flags & (SACKED | LOST | RETRANS) == LOST {
                let len = d.end_seq.wrapping_sub(start);
                let fin = d.flags & FIN != 0;
                if !payload_allowed && !(len == 1 && fin) {
                    return None;
                }
                *cursor = start;
                return Some((i, start, len, fin));
            }
            start = d.end_seq;
            if payload_allowed {
                *cursor = start;
            }
            i += 1;
        }
        None
    }

    #[cfg(test)]
    pub fn next_retransmit(&mut self, payload_allowed: bool) -> Option<(usize, u32, u32, bool)> {
        let mut cursor = self.retrans_cursor;
        let candidate = self.scan_retransmit(payload_allowed, &mut cursor);
        self.retrans_cursor = cursor;
        candidate
    }

    /// Extends the whole `cap`-byte lost descriptor `i` over its successors that one TSO packet
    /// can resend with it: each still LOST (neither SACKed nor retransmitted), without FIN, at most
    /// `cap` bytes, and only the last one shorter. Returns the descriptor count (at most `max`) and
    /// the end sequence of the run.
    pub fn lost_run(&self, i: usize, cap: u32, max: usize) -> (usize, u32) {
        let mut n = 1;
        let mut end = self.queue[i].end_seq;
        while n < max
            && let Some(d) = self.queue.get(i + n)
        {
            let len = d.end_seq.wrapping_sub(end);
            if d.flags & (SACKED | LOST | RETRANS | FIN) != LOST || len == 0 || len > cap {
                break;
            }
            n += 1;
            end = d.end_seq;
            if len < cap {
                break;
            }
        }
        (n, end)
    }

    /// The newest segment that is neither SACKed nor already retransmitted: the probe a tail loss
    /// probe resends.
    pub fn last_unsacked(&self) -> Option<(usize, u32, u32, bool)> {
        let i = self
            .queue
            .iter()
            .rposition(|d| d.flags & (SACKED | RETRANS) == 0)?;
        let start = self.start_of(i);
        let d = &self.queue[i];
        Some((i, start, d.end_seq.wrapping_sub(start), d.flags & FIN != 0))
    }

    pub fn split(&mut self, i: usize, at: u32) {
        let d = &mut self.queue[i];
        if d.end_seq == at {
            return;
        }
        let tail = *d;
        d.end_seq = at;
        d.flags &= !FIN;
        self.queue.insert(i + 1, tail);
        self.check();
    }

    /// Refresh the entire delivery snapshot, not the original send's app-limited flag.
    pub fn retransmitted(&mut self, i: usize, stamp: &mut Descriptor) {
        let start = self.start_of(i);
        let d = &mut self.queue[i];
        debug_assert!(d.flags & (RETRANS | SACKED) == 0);
        let n = d.end_seq.wrapping_sub(start);
        stamp.tx_in_flight += n;
        *d = Descriptor {
            end_seq: d.end_seq,
            flags: (d.flags & !APP_LIMITED) | stamp.flags | RETRANS | EVER_RETRANS,
            ..*stamp
        };
        self.retrans += n;
        self.retrans_cursor = seq::max(self.retrans_cursor, d.end_seq);
        self.check();
    }

    /// Recomputes every incremental counter from the descriptors and asserts they agree
    /// (debug builds), together with ordering, cursor and hint invariants. gVisor #14092 leaked
    /// `Outstanding` and stalled for 15 s.
    pub fn check(&self) {
        #[cfg(debug_assertions)]
        {
            let (mut s, mut l, mut r, mut o) = (0, 0, 0, 0);
            let mut start = self.start;
            for d in &self.queue {
                let n = d.end_seq.wrapping_sub(start);
                assert!(
                    n != 0 && n < 1 << 31,
                    "descriptors are non-empty and ascending"
                );
                o += n;
                if d.flags & SACKED != 0 {
                    s += n;
                    assert!(
                        d.flags & (LOST | RETRANS) == 0,
                        "SACKed data is neither lost nor retransmitted"
                    );
                    assert!(
                        seq::le(d.end_seq, self.highest_sacked),
                        "highest_sacked covers every SACKed descriptor"
                    );
                }
                if d.flags & LOST != 0 {
                    l += n;
                }
                if d.flags & RETRANS != 0 {
                    r += n;
                }
                // Plain loops: an unoptimised iterator chain here took most of a simulation's time.
                if d.flags & SACKED == 0
                    && let Some(runs) = &self.runs
                {
                    for &(lo, hi) in &runs.spans {
                        assert!(
                            !(seq::lt(lo, d.end_seq) && seq::lt(start, hi)),
                            "a remembered SACK run covers only SACKed descriptors"
                        );
                    }
                }
                start = d.end_seq;
            }
            assert_eq!(
                (self.outstanding, self.sacked, self.lost, self.retrans),
                (o, s, l, r)
            );
            assert!(
                seq::ge(self.highest_sacked, self.start) && seq::le(self.highest_sacked, start),
                "highest_sacked stays inside the queue"
            );
            assert!(
                seq::ge(self.retrans_cursor, self.start) && seq::le(self.retrans_cursor, start),
                "the retransmit cursor stays inside the queue"
            );
            assert!(
                self.capacity_charged == 0 || self.queue.len() <= self.capacity_charged,
                "descriptors never outgrow their pool charge"
            );
        }
    }

    /// The scoreboard spans exactly `snd_una..snd_nxt` of a synchronized connection.
    pub fn check_bounds(&self, snd_una: u32, snd_nxt: u32) {
        debug_assert_eq!(self.start, snd_una, "scoreboard starts at snd_una");
        debug_assert_eq!(
            self.queue.back().map_or(self.start, |d| d.end_seq),
            snd_nxt,
            "scoreboard ends at snd_nxt"
        );
    }
}

