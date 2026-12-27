//! Loss recovery state machine: RACK-TLP for SACK peers, NewReno (RFC 6582) otherwise, PRR for
//! the window reduction, and spurious-recovery undo (DSACK, Eifel and F-RTO).

use std::time::{Duration, Instant};

use super::cc::{Cc, CcEvent, Snapshot};
use super::prr::Prr;
use super::rack::{Rack, TlpOutcome};
use super::sent::{Acked, Sent};
use super::seq;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Open,
    Recovery,
    Loss,
}

/// F-RTO (RFC 5682) progress after a retransmission timeout.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Frto {
    Off,
    /// The first segment was retransmitted; waiting for the ACK that decides what comes next.
    Armed,
    /// Step 2b: new data goes out instead of further retransmissions.
    NewData,
}

/// State that only a loss episode needs, so it is heap-allocated while one lasts and an idle
/// flow pays a pointer: what to restore if the event turns out spurious, and PRR's counters.
struct Episode {
    saved: Snapshot,
    /// Bytes retransmitted in this episode, and how many of them the peer reported as duplicates.
    retrans: u32,
    dsacked: u32,
    /// Timestamp clock reading of the episode's first retransmission (Eifel, RFC 3522).
    stamp: Option<u32>,
    prr: Prr,
}

impl Episode {
    // When prior retransmissions are already in flight from an earlier episode or TLP
    // (`prior_retrans > 0`), honk conservatively disables DSACK/Eifel undo for this episode via
    // the `u32::MAX` sentinel without growing `Episode` (more conservative than Linux
    // `tcp_init_undo`, which decrements `undo_retrans` per packet).
    fn new(cc: &Cc, prior_retrans: u32) -> Box<Episode> {
        Box::new(Episode {
            saved: cc.snapshot(),
            retrans: if prior_retrans == 0 { 0 } else { u32::MAX },
            dsacked: 0,
            stamp: None,
            prr: Prr::default(),
        })
    }

    fn undo_enabled(&self) -> bool {
        self.retrans != u32::MAX
    }

    /// Every retransmission has been reported as a duplicate: the originals had arrived.
    fn all_duplicated(&self) -> bool {
        self.retrans > 0 && self.undo_enabled() && self.retrans <= self.dsacked
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Counters {
    /// Congestion events: fast recoveries and tail-loss-probe discoveries.
    pub loss_events: u32,
    /// Episodes later proven spurious, whether they began with fast recovery or an RTO.
    pub spurious_recoveries: u32,
    /// Congestion-state restorations (one per proven-spurious episode that restored a window).
    pub undo_count: u32,
    pub tlp_probes: u32,
}

pub struct Recovery {
    state: State,
    /// Highest sequence sent when the episode began; ACKing it ends the episode.
    recover: u32,
    dupacks: u32,
    reno_sacked: u32,
    /// NewReno saw a partial ACK: the retransmission timer is no longer restarted (RFC 6582 §4,
    /// "impatient"), so a peer that drops most out-of-order data cannot hold recovery hostage.
    partial_seen: bool,
    keep_rto: bool,
    reducing: bool,
    pub rack: Rack,
    ep: Option<Box<Episode>>,
    frto: Frto,
    pub counters: Counters,
}

pub struct AckCtx<'a> {
    pub epoch: Instant,
    pub now: Instant,
    pub ack: u32,
    /// Bytes the cumulative ACK advanced.
    pub acked: u32,
    /// A pure duplicate ACK (no data, no window change).
    pub dup: bool,
    pub delivered: u64,
    pub info: &'a Acked,
    /// Bytes of the DSACK block, if the ACK carried one.
    pub dsack: u32,
    /// The ACK echoes a timestamp older than the episode's first retransmission.
    pub eifel: bool,
    pub snd_nxt: u32,
    pub mss: u32,
    pub flight_before: u32,
    pub sack: bool,
    pub srtt: Duration,
    pub min_rtt: Duration,
}

impl Recovery {
    pub(super) fn overhead_bound() -> usize {
        std::mem::size_of::<Episode>()
    }

    pub fn new(seq: u32) -> Recovery {
        Recovery {
            state: State::Open,
            recover: seq,
            dupacks: 0,
            reno_sacked: 0,
            partial_seen: false,
            keep_rto: false,
            reducing: false,
            rack: Rack::new(seq),
            ep: None,
            frto: Frto::Off,
            counters: Counters::default(),
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn in_recovery(&self) -> bool {
        self.state == State::Recovery
    }

    pub fn pipe(&self, sent: &Sent, sack: bool) -> u32 {
        let virtual_sacked = if sack { 0 } else { self.reno_sacked };
        sent.pipe().saturating_sub(virtual_sacked)
    }

    /// Bytes that may be sent now: PRR's allowance while the window is being reduced.
    pub fn budget(&self, pipe: u32, cwnd: u32) -> u32 {
        match &self.ep {
            Some(e) if self.reducing => e.prr.allow(),
            _ => cwnd.saturating_sub(pipe),
        }
    }

    /// F-RTO step 2b: send new data, not more retransmissions.
    pub fn hold_retransmits(&self) -> bool {
        self.frto == Frto::NewData
    }

    /// With no new data to send, step 2b cannot proceed: fall back to conventional loss recovery
    /// (RFC 5682 §3) instead of idling until the next timeout retransmits one segment.
    pub fn end_frto(&mut self) {
        self.frto = Frto::Off;
    }

    /// The ACK just processed must not restart the retransmission timer.
    pub fn keep_rto(&self) -> bool {
        self.keep_rto
    }

    /// Whether this recovery episode has already processed a NewReno partial ACK (RFC 6582 §4).
    pub fn partial_seen(&self) -> bool {
        self.partial_seen
    }

    /// The timestamp clock reading of the first retransmission of the current episode.
    pub fn retrans_stamp(&self) -> Option<u32> {
        self.ep.as_ref().and_then(|e| e.stamp)
    }

    /// Only retransmissions need a timestamp for undo.
    pub fn sent_bytes(&mut self, n: u32, retransmit_ts: Option<u32>) {
        let reducing = self.reducing;
        if let Some(e) = &mut self.ep {
            if reducing {
                e.prr.sent(n);
            }
            if let Some(ts_now) = retransmit_ts
                && e.undo_enabled()
            {
                e.retrans = e.retrans.saturating_add(n);
                if e.undo_enabled() {
                    e.stamp.get_or_insert(ts_now);
                } else {
                    e.stamp = None;
                }
            }
        }
    }

    pub fn reo_deadline(&self) -> Option<Instant> {
        self.rack.timer
    }

    fn reo_wnd(&self, sent: &Sent, srtt: Duration, min_rtt: Duration, mss: u32) -> Duration {
        self.rack
            .reo_wnd(min_rtt, srtt, self.state != State::Open, sent.sacked, mss)
    }

    pub fn reo_wnd_now(&self, sent: &Sent, rtt: &super::rtt::Rtt, mss: u32) -> Duration {
        let srtt = rtt.srtt().unwrap_or_default();
        self.reo_wnd(sent, srtt, rtt.min_rtt().unwrap_or(srtt), mss)
    }

    fn detect(&mut self, sent: &mut Sent, cc: &mut Cc, at: Instant, c: &AckCtx) -> bool {
        if c.acked == 0 && !self.rack.needs_scan(sent.start) {
            return false;
        }
        let reo = self.reo_wnd(sent, c.srtt, c.min_rtt, c.mss);
        self.rack
            .detect(sent, c.epoch, at, reo, cc.losses(c.info.now, c.delivered))
    }

    fn event(&self, sent: &Sent, c: &AckCtx) -> CcEvent {
        CcEvent {
            now: c.now,
            now_ns: c.info.now,
            delivered: c.delivered,
            mss: c.mss,
            min_rtt: c.min_rtt,
            in_flight: self.pipe(sent, c.sack),
            state: self.state,
        }
    }

    pub fn ack(&mut self, sent: &mut Sent, cc: &mut Cc, c: &AckCtx) {
        self.keep_rto = false;
        // A receive-only flow can still receive DSACK and tail-probe feedback.
        if c.flight_before == 0
            && c.dsack == 0
            && self.state == State::Open
            && self.rack.tlp.is_none()
        {
            return;
        }
        let advanced = c.acked != 0;
        if advanced && self.state == State::Open {
            self.dupacks = 0;
            self.reno_sacked = 0;
        }
        if c.sack {
            self.rack.on_delivery(
                c.info.now,
                c.info.newest,
                c.info.reordered,
                c.dsack != 0,
                c.ack,
                c.snd_nxt,
            );
            self.rack.trim(sent.start);
        }
        if c.dsack != 0
            && let Some(e) = &mut self.ep
        {
            e.dsacked = e.dsacked.saturating_add(c.dsack);
        }
        if self.rack.tlp.is_some() {
            let outcome = self
                .rack
                .on_tlp_ack(c.ack, advanced, c.dup && c.info.delivered == 0);
            if outcome == TlpOutcome::Loss && self.state == State::Open {
                // The probe repaired a loss: one congestion event, without a recovery episode.
                cc.on_loss(&self.event(sent, c), 0);
                self.counters.loss_events += 1;
            }
        }
        match self.state {
            State::Open => self.open_ack(sent, cc, c),
            State::Recovery => self.recovery_ack(sent, cc, c),
            State::Loss => self.loss_ack(sent, cc, c),
        }
        sent.check();
    }

    fn open_ack(&mut self, sent: &mut Sent, cc: &mut Cc, c: &AckCtx) {
        let before = sent.total_lost;
        let lost = if c.sack {
            self.detect(sent, cc, c.now, c)
        } else {
            if c.dup && sent.outstanding != 0 {
                self.dupacks += 1;
                self.reno_sacked = self
                    .reno_sacked
                    .saturating_add(c.mss)
                    .min(sent.outstanding.saturating_sub(c.mss));
            }
            self.dupacks >= 3
        };
        if lost {
            if !c.sack {
                sent.mark_first_lost(cc.losses(c.info.now, c.delivered));
            }
            self.enter_recovery(sent, cc, c, sent.total_lost.wrapping_sub(before));
        }
    }

    /// The reorder timer fired: RACK may now find losses without any ACK arriving.
    pub fn reo_timeout(
        &mut self,
        sent: &mut Sent,
        cc: &mut Cc,
        epoch: Instant,
        snd_nxt: u32,
        path: CcEvent,
        srtt: Duration,
    ) {
        let CcEvent {
            now, mss, min_rtt, ..
        } = path;
        let ctx = Acked::new(super::elapsed_ns(epoch, now), min_rtt);
        let c = AckCtx {
            epoch,
            now,
            ack: sent.start,
            acked: 0,
            dup: false,
            info: &ctx,
            delivered: path.delivered,
            dsack: 0,
            eifel: false,
            snd_nxt,
            mss,
            flight_before: sent.outstanding,
            sack: true,
            srtt,
            min_rtt,
        };
        // Evaluate at each timer's own target time, not at the (possibly later) processing time.
        while let Some(target) = self.rack.timer.filter(|&t| t <= now) {
            let before = sent.total_lost;
            let lost = self.detect(sent, cc, target, &c);
            if lost && self.state == State::Open {
                self.enter_recovery(sent, cc, &c, sent.total_lost.wrapping_sub(before));
            }
        }
        // Segments marked lost lower the pipe; PRR's allowance must see that without waiting for
        // an ACK that may never come.
        if self.reducing {
            self.prr_ack(sent, cc, &c);
        }
    }

    fn enter_recovery(&mut self, sent: &Sent, cc: &mut Cc, c: &AckCtx, newly_lost: u32) {
        let mut ep = Episode::new(cc, sent.retrans);
        self.recover = c.snd_nxt;
        self.state = State::Recovery;
        self.reducing = cc.uses_prr();
        self.partial_seen = false;
        cc.on_loss(&self.event(sent, c), newly_lost);
        if self.reducing {
            ep.prr = Prr::new(c.flight_before.max(c.mss), c.mss);
        }
        self.ep = Some(ep);
        if self.reducing {
            self.prr_ack(sent, cc, c);
        }
        self.rack.on_recovery();
        self.counters.loss_events += 1;
    }

    fn prr_ack(&mut self, sent: &Sent, cc: &Cc, c: &AckCtx) {
        let delivered = if c.sack {
            c.info.delivered
        } else if c.dup {
            c.mss
        } else {
            c.acked
        };
        let pipe = self.pipe(sent, c.sack);
        if let Some(e) = &mut self.ep {
            e.prr.on_ack(delivered, pipe, cc.ssthresh(), c.mss);
        }
    }

    fn recovery_ack(&mut self, sent: &mut Sent, cc: &mut Cc, c: &AckCtx) {
        let advanced = c.acked != 0;
        if seq::ge(sent.start, self.recover) {
            self.exit(sent, cc, c);
            return;
        }
        if c.sack {
            self.detect(sent, cc, c.now, c);
        } else if advanced {
            // Partial ACK (RFC 6582 §3.2 step 3): the next unacknowledged segment is lost too.
            let removed = self.reno_sacked.min(c.acked);
            self.reno_sacked -= removed;
            sent.mark_first_lost(cc.losses(c.info.now, c.delivered));
            self.keep_rto = self.partial_seen;
            self.partial_seen = true;
        } else if c.dup {
            self.dupacks += 1;
            self.reno_sacked = self
                .reno_sacked
                .saturating_add(c.mss)
                .min(sent.outstanding.saturating_sub(c.mss));
        }
        let undo_enabled = self.ep.as_ref().is_some_and(|e| e.undo_enabled());
        let duplicated = self.ep.as_ref().is_some_and(|e| e.all_duplicated());
        if duplicated || (undo_enabled && advanced && c.eifel) {
            self.undo_window(cc, c.delivered);
            self.reducing = false;
            return;
        }
        if self.reducing {
            self.prr_ack(sent, cc, c);
        }
    }

    fn exit(&mut self, sent: &mut Sent, cc: &mut Cc, c: &AckCtx) {
        if self
            .ep
            .as_ref()
            .is_some_and(|e| e.undo_enabled() && (e.retrans <= e.dsacked || c.eifel))
        {
            self.undo_window(cc, c.delivered);
        }
        self.finish(cc);
        self.dupacks = 0;
        self.reno_sacked = 0;
        self.partial_seen = false;
        // Data sent during recovery and lost since is a fresh congestion event (Linux
        // `tcp_time_to_recover`: `lost_out != 0`), not part of the episode that just ended.
        if sent.lost != 0 {
            self.enter_recovery(sent, cc, c, 0);
        }
    }

    fn finish(&mut self, cc: &mut Cc) {
        self.ep = None;
        self.state = State::Open;
        self.frto = Frto::Off;
        self.reducing = false;
        cc.on_recovery_exit();
    }

    /// The loss event never happened: restore the window saved before it.
    fn undo_window(&mut self, cc: &mut Cc, delivered: u64) {
        if let Some(e) = self.ep.take() {
            cc.undo(e.saved, delivered);
            self.counters.spurious_recoveries += 1;
            self.counters.undo_count += 1;
        }
    }

    pub fn rto(&mut self, sent: &mut Sent, cc: &mut Cc, snd_nxt: u32, mut path: CcEvent) {
        let first = self.state == State::Open;
        if self.ep.is_none() {
            // An early undo can consume the episode while TCP is still in recovery.
            cc.save_undo();
            self.ep = Some(Episode::new(cc, sent.retrans));
        }
        self.state = State::Loss;
        self.recover = snd_nxt;
        self.dupacks = 0;
        self.reno_sacked = 0;
        self.partial_seen = false;
        self.reducing = false;
        self.frto = Frto::Armed;
        self.rack.tlp = None;
        let before = sent.total_lost;
        sent.mark_all_lost(cc.losses(path.now_ns, path.delivered));
        path.state = self.state;
        path.in_flight = sent.pipe();
        cc.on_rto(&path, first, sent.total_lost.wrapping_sub(before));
        self.rack.reset_after_rto(sent);
    }

    fn loss_ack(&mut self, sent: &mut Sent, cc: &mut Cc, c: &AckCtx) {
        let advanced = c.acked != 0;
        let recovered = seq::ge(sent.start, self.recover);
        if c.sack {
            self.detect(sent, cc, c.now, c);
        }
        let undo_enabled = self.ep.as_ref().is_some_and(|e| e.undo_enabled());
        let duplicated = self.ep.as_ref().is_some_and(|e| e.all_duplicated());
        if duplicated || (undo_enabled && advanced && c.eifel) {
            self.undo_loss(sent, cc, c);
            return;
        }
        if self.frto != Frto::Off {
            if c.info
                .orig_end
                .is_some_and(|end| seq::le(end, self.recover))
            {
                // Step 3b: data that was never retransmitted has been acknowledged, so the
                // timeout fired on a delayed rather than a lost segment.
                self.undo_loss(sent, cc, c);
                return;
            }
            let sack_delivered = c.info.delivered > c.acked;
            if seq::gt(c.snd_nxt, self.recover) {
                // Step 3a: new data went out and nothing proves it arrived: the loss was real.
                self.frto = Frto::Off;
            } else if advanced && !recovered && self.frto == Frto::Armed && !sack_delivered {
                self.recover = c.snd_nxt;
                self.frto = Frto::NewData;
            } else {
                self.frto = Frto::Off;
            }
        }
        if recovered && seq::ge(sent.start, self.recover) {
            self.finish(cc);
        }
    }

    /// Spurious timeout: nothing was lost, so nothing is marked lost either.
    fn undo_loss(&mut self, sent: &mut Sent, cc: &mut Cc, c: &AckCtx) {
        self.undo_window(cc, c.delivered);
        self.finish(cc);
        sent.unmark_lost();
        self.rack.reset(sent);
    }
}

