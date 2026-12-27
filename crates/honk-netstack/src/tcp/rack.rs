//! RACK-TLP (RFC 8985): time-based loss detection for SACK peers.
//!
//! RACK compares send times. Every unsacked, not yet lost segment sent before the newest delivered
//! one is lost once `rack.rtt + reo_wnd` has passed since it was sent. Segments that were never
//! retransmitted are in send order already, so a sequence cursor walks them; only retransmissions
//! need the lazy FIFO keyed by transmit time (stale entries are skipped when they reach the head).
//! Each segment is therefore visited O(1) times instead of once per ACK.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::sent::{EVER_RETRANS, LOST, Newest, RETRANS, SACKED, Sent};
use super::{Room, seq};

const FIFO_FLOOR: usize = super::sent::FLOOR_SLOTS;
type Retransmit = (u32, u64);

#[derive(Default)]
struct Retransmits {
    entries: VecDeque<Retransmit>,
    reservation: Option<crate::MemoryReservation>,
}

impl std::ops::Deref for Retransmits {
    type Target = VecDeque<Retransmit>;

    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl std::ops::DerefMut for Retransmits {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.entries
    }
}

/// Linux's `TCP_DELACK_MAX`: a lone segment may wait this long for its ACK.
pub const MAX_ACK_DELAY: Duration = Duration::from_millis(200);
/// Reorder-window growth is bounded by SRTT; this bounds the multiplier itself.
const MAX_STEPS: u8 = 16;
/// Recoveries without DSACK before the reorder window shrinks back to min_rtt/4.
const PERSIST: u8 = 16;
const DUPTHRESH: u32 = 3;

#[derive(Default)]
pub struct Rack {
    /// Transmit time, end sequence and RTT of the newest segment known delivered.
    newest: Option<(u64, u32)>,
    scan_pending: bool,
    rtt_ns: u64,
    /// Reordering has been observed, so the reorder window stays non-zero.
    reord_seen: bool,
    steps: u8,
    persist: u8,
    /// `snd_nxt` when the window last grew: DSACKs raise it at most once per round trip.
    step_seq: u32,
    /// Reorder timer, as the time it was computed for (not when it is processed).
    pub timer: Option<Instant>,
    cursor: u32,
    retransmits: Option<Box<Retransmits>>,
    pub tlp: Option<Tlp>,
    /// A DSACK arrived since the probe was sent.
    tlp_dsack: bool,
}

/// The one outstanding tail loss probe.
#[derive(Clone, Copy)]
pub struct Tlp {
    pub high_seq: u32,
    pub retransmit: bool,
}

/// How an ACK of a tail loss probe is to be interpreted (RFC 8985 §7.4).
#[derive(PartialEq, Eq, Debug)]
pub enum TlpOutcome {
    Pending,
    /// The probe repaired a loss the sender had not yet noticed: one congestion event.
    Loss,
    Done,
}

impl Rack {
    pub(super) fn overhead_bound() -> usize {
        std::mem::size_of::<Retransmits>() + 3 * FIFO_FLOOR * std::mem::size_of::<Retransmit>()
    }

    pub(super) fn ensure_room<const IOV: bool>(
        &mut self,
        pool: &super::ring::Pool,
        extra: usize,
    ) -> Room {
        let budget = pool.index_budget();
        if !IOV && budget.is_none() {
            return Room::Ready;
        }
        let old = self.retransmits.as_deref();
        let (len, capacity) = old.map_or((0, 0), |q| (q.len(), q.capacity()));
        if extra <= capacity - len {
            return Room::Ready;
        }
        let Some(budget) = budget else {
            self.retransmits.get_or_insert_default().reserve(extra);
            return Room::Grew;
        };
        let Some(capacity) = len
            .checked_add(extra)
            .and_then(|needed| needed.max(FIFO_FLOOR).checked_next_power_of_two())
        else {
            return Room::Refused;
        };
        let Some(bytes) = capacity
            .saturating_sub(FIFO_FLOOR)
            .checked_mul(std::mem::size_of::<Retransmit>())
            .and_then(|n| n.checked_mul(3))
        else {
            return Room::Refused;
        };
        let old_bytes = old
            .and_then(|q| q.reservation.as_ref())
            .map_or(0, crate::MemoryReservation::bytes);
        let Some(reservation) = budget.reserve(bytes.saturating_sub(old_bytes)) else {
            return Room::Refused;
        };
        let q = self.retransmits.get_or_insert_default();
        q.reserve_exact(capacity - len);
        assert!(q.capacity() <= capacity, "unfunded RACK FIFO capacity");
        if let Some(held) = &mut q.reservation {
            held.absorb(reservation);
        } else {
            q.reservation = Some(reservation);
        }
        Room::Grew
    }

    pub fn new(start: u32) -> Rack {
        Rack {
            steps: 1,
            step_seq: start,
            cursor: start,
            ..Rack::default()
        }
    }

    /// Feeds the newest delivered segment and reordering evidence of one ACK.
    pub fn on_delivery(
        &mut self,
        now: u64,
        newest: Option<Newest>,
        reordered: bool,
        dsack: bool,
        ack: u32,
        snd_nxt: u32,
    ) {
        if let Some(n) = newest {
            let newer = self.newest.is_none_or(|(ts, end)| {
                n.xmit_ts > ts || (n.xmit_ts == ts && seq::gt(n.end_seq, end))
            });
            if newer {
                self.newest = Some((n.xmit_ts, n.end_seq));
                self.scan_pending = true;
                self.rtt_ns = now.saturating_sub(n.xmit_ts);
            }
        }
        self.reord_seen |= reordered;
        if dsack {
            self.reord_seen = true;
            if seq::ge(ack, self.step_seq) {
                self.steps = (self.steps + 1).min(MAX_STEPS);
                self.step_seq = snd_nxt;
            }
            self.persist = PERSIST;
            if self.tlp.is_some() {
                self.tlp_dsack = true;
            }
        }
    }

    /// Each loss recovery without a DSACK in between ages the enlarged window.
    pub fn on_recovery(&mut self) {
        if self.persist > 0 {
            self.persist -= 1;
            if self.persist == 0 {
                self.steps = 1;
            }
        }
    }

    /// Reorder window (RFC 8985 §6.2 step 4). Zero while no reordering has been seen and either a
    /// recovery is under way or DupThresh segments are SACKed, as Linux does.
    pub fn reo_wnd(
        &self,
        min_rtt: Duration,
        srtt: Duration,
        recovering: bool,
        sacked: u32,
        mss: u32,
    ) -> Duration {
        if !self.reord_seen && (recovering || sacked >= DUPTHRESH * mss) {
            return Duration::ZERO;
        }
        (min_rtt / 4 * u32::from(self.steps.max(1))).min(srtt)
    }

    fn older(&self, ts: u64, end: u32) -> bool {
        self.newest
            .is_some_and(|(nts, nend)| ts < nts || (ts == nts && seq::lt(end, nend)))
    }

    /// A recovery-exit ACK can advance the frontier without scanning. Retransmissions
    /// can fall behind even an unchanged frontier on the same tick (end sequence tie-break).
    pub fn needs_scan(&self, start: u32) -> bool {
        self.timer.is_some()
            || seq::le(self.cursor, start)
            || self.retransmits.is_some()
            || self.scan_pending
    }

    /// Marks lost everything RACK deems lost at time `at`, and arms the reorder timer for the
    /// earliest segment that is merely overdue-to-be. Returns whether anything was newly marked.
    pub fn detect(
        &mut self,
        sent: &mut Sent,
        epoch: Instant,
        at: Instant,
        reo_wnd: Duration,
        mut notify: impl FnMut(super::sent::Lost<'_>),
    ) -> bool {
        let mut timer: Option<Instant> = None;
        let mut marked = false;
        let wait = Duration::from_nanos(self.rtt_ns).saturating_add(reo_wnd);
        let deadline = |ts| epoch.checked_add(Duration::from_nanos(ts).saturating_add(wait));
        self.scan_pending = false;
        let mut cursor = self.cursor;
        if seq::lt(cursor, sent.start) {
            cursor = sent.start;
        }
        let mut i = sent.queue.partition_point(|d| seq::le(d.end_seq, cursor));
        while i < sent.queue.len() {
            let d = &sent.queue[i];
            if d.flags & (SACKED | LOST | EVER_RETRANS) != 0 {
                cursor = d.end_seq;
                i += 1;
                continue;
            }
            if !self.older(d.xmit_ts, d.end_seq) {
                break;
            }
            let Some(due) = deadline(d.xmit_ts) else {
                self.scan_pending = true; // a shorter reorder window may fit next time
                break;
            };
            if due > at {
                timer = Some(due);
                break;
            }
            cursor = d.end_seq;
            sent.mark_lost_index(i, &mut notify);
            marked = true;
            i += 1;
        }
        self.cursor = cursor;
        while let Some(&(end, ts)) = self.retransmits.as_ref().and_then(|q| q.front()) {
            let Some(i) = sent.find_end(end).filter(|&i| {
                sent.queue[i].xmit_ts == ts && sent.queue[i].flags & (RETRANS | SACKED) == RETRANS
            }) else {
                self.pop_retransmit();
                continue;
            };
            if !self.older(ts, end) {
                break;
            }
            let Some(due) = deadline(ts) else { break };
            if due > at {
                timer = Some(timer.map_or(due, |t| t.min(due)));
                break;
            }
            self.pop_retransmit();
            sent.mark_retransmission_lost(i, &mut notify);
            marked = true;
        }
        self.timer = timer;
        sent.check();
        marked
    }

    /// Everything unsacked is lost again and the scan restarts (RTO, or undo of a loss mark).
    pub fn reset(&mut self, sent: &Sent) {
        self.cursor = sent.start;
        self.retransmits = None;
        self.timer = None;
    }

    /// After an RTO every outstanding segment is marked lost, so there is nothing for the cursor.
    pub fn reset_after_rto(&mut self, sent: &Sent) {
        self.cursor = sent.queue.back().map_or(sent.start, |d| d.end_seq);
        self.retransmits = None;
        self.timer = None;
    }

    pub fn on_retransmit(&mut self, end: u32, now: u64) {
        self.retransmits
            .get_or_insert_default()
            .push_back((end, now));
    }

    #[cfg(test)]
    pub fn pending_retransmits(&self) -> usize {
        self.retransmits.as_ref().map_or(0, |q| q.len())
    }

    #[cfg(test)]
    pub(super) fn retransmit_entries(&self) -> Option<&VecDeque<Retransmit>> {
        self.retransmits.as_deref().map(|q| &q.entries)
    }

    fn pop_retransmit(&mut self) {
        if let Some(q) = &mut self.retransmits {
            q.pop_front();
            if q.is_empty() {
                self.retransmits = None;
            }
        }
    }

    /// Releases entries the cumulative ACK has passed so the FIFO stays bounded.
    pub fn trim(&mut self, start: u32) {
        while self
            .retransmits
            .as_ref()
            .and_then(|q| q.front())
            .is_some_and(|&(end, _)| seq::le(end, start))
        {
            self.pop_retransmit();
        }
    }

    pub fn start_tlp(&mut self, high_seq: u32, retransmit: bool) {
        self.tlp = Some(Tlp {
            high_seq,
            retransmit,
        });
        self.tlp_dsack = false;
    }

    /// RFC 8985 §7.4 as implemented by Linux `tcp_process_tlp_ack`.
    pub fn on_tlp_ack(&mut self, ack: u32, advanced: bool, pure_dup: bool) -> TlpOutcome {
        let Some(tlp) = self.tlp else {
            return TlpOutcome::Done;
        };
        if seq::lt(ack, tlp.high_seq) {
            return TlpOutcome::Pending;
        }
        let outcome = if !tlp.retransmit || self.tlp_dsack {
            TlpOutcome::Done
        } else if seq::gt(ack, tlp.high_seq) {
            TlpOutcome::Loss
        } else if pure_dup && !advanced {
            TlpOutcome::Done
        } else {
            return TlpOutcome::Pending;
        };
        self.tlp = None;
        outcome
    }
}

