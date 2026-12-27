//! Congestion-control seam. Packet accounting and loss detection live outside CC; a controller
//! sets the congestion window and pacing rate and decides whether to use PRR.

use std::time::{Duration, Instant};

use super::bbr::Bbr;
use super::cubic::Cubic;
use super::delivery::RateSample;
use super::recovery::State;
use super::sent::Lost;
use crate::CongestionControl;

pub enum Cc {
    Cubic(Cubic),
    Bbr(Box<Bbr>),
    #[cfg(test)]
    Reno(Reno),
}

#[cfg(test)]
pub struct Reno {
    cwnd: u32,
    ssthresh: u32,
    credit: u64,
}

#[derive(Clone, Copy, Default)]
pub struct Snapshot {
    pub cwnd: u32,
    pub ssthresh: u32,
    pub w_max: u32,
    pub cwnd_prior: u32,
}

/// Path state at the callback, after updating the scoreboard and recovery state.
pub struct CcEvent {
    pub now: Instant,
    pub now_ns: u64,
    pub delivered: u64,
    pub mss: u32,
    pub min_rtt: Duration,
    pub in_flight: u32,
    pub state: State,
}

pub struct CcAck {
    pub path: CcEvent,
    pub sample: RateSample,
    /// Bytes newly acknowledged by the cumulative ACK.
    pub bytes: u32,
    /// The sender used its window: growth is only valid then (RFC 7661).
    pub cwnd_limited: bool,
    pub was_recovery: bool,
    pub srtt: Duration,
    pub snd_una: u32,
    pub snd_nxt: u32,
}

impl CcAck {
    /// The ACK ending fast recovery must not grow a loss-based window either.
    pub fn in_recovery(&self) -> bool {
        self.was_recovery || self.path.state == State::Recovery
    }
}

impl Cc {
    pub fn new(algorithm: CongestionControl, mss: u32, seed: u32) -> Cc {
        match algorithm {
            CongestionControl::Cubic => Cc::Cubic(Cubic::new(initial_window(mss))),
            CongestionControl::Bbr => Cc::Bbr(Box::new(Bbr::new(mss, seed))),
        }
    }

    /// SYN negotiation and passive admission may both lower MSS before the first data.
    pub fn reinit_mss(&mut self, mss: u32) {
        match self {
            Self::Cubic(c) => *c = Cubic::new(initial_window(mss)),
            Self::Bbr(b) => b.reinit_mss(mss),
            #[cfg(test)]
            Self::Reno(r) => r.cwnd = initial_window(mss),
        }
    }

    #[cfg(test)]
    pub fn reno(mss: u32) -> Cc {
        Cc::Reno(Reno {
            cwnd: initial_window(mss),
            ssthresh: u32::MAX,
            credit: 0,
        })
    }

    pub fn cwnd(&self) -> u32 {
        match self {
            Cc::Cubic(c) => c.cwnd(),
            Cc::Bbr(b) => b.cwnd,
            #[cfg(test)]
            Cc::Reno(r) => r.cwnd,
        }
    }

    pub fn ssthresh(&self) -> u32 {
        match self {
            Cc::Cubic(c) => c.ssthresh(),
            Cc::Bbr(b) => b.ssthresh(),
            #[cfg(test)]
            Cc::Reno(r) => r.ssthresh,
        }
    }

    pub fn in_slow_start(&self) -> bool {
        self.cwnd() < self.ssthresh()
    }

    /// Bytes/s. Window-based controllers use 2.0 in slow start and 1.2 afterwards.
    pub fn pacing_rate(&self, srtt_us: u32) -> Option<u64> {
        if let Self::Bbr(b) = self {
            return Some(b.pacing_rate);
        }
        // Use the RTT estimator's native units; zero means there is no sample yet.
        let scale = if self.in_slow_start() {
            2_000_000
        } else {
            1_200_000
        };
        (u64::from(self.cwnd()) * scale)
            .checked_div(u64::from(srtt_us))
            .map(|rate| rate.max(1))
    }

    /// Estimated bottleneck bandwidth in bytes/s (BBR only, `None` until sampled).
    pub fn estimated_bw(&self) -> Option<u64> {
        match self {
            Self::Bbr(b) => {
                let bw = b.bw();
                (bw > 0).then_some(bw)
            }
            Self::Cubic(_) => None,
            #[cfg(test)]
            Self::Reno(_) => None,
        }
    }

    pub fn uses_prr(&self) -> bool {
        !matches!(self, Self::Bbr(_))
    }

    pub fn on_recovery_exit(&mut self) {
        if let Self::Bbr(b) = self {
            b.exit_recovery();
        }
    }

    pub fn save_undo(&mut self) {
        if let Self::Bbr(b) = self {
            b.save_undo();
        }
    }

    pub fn losses(&mut self, now: u64, delivered: u64) -> impl FnMut(Lost<'_>) {
        // One scan may both cut short a probe and mark more losses after the phase
        // change. Snapshot before its first mark, not when Recovery sees the total.
        let mut first = true;
        move |loss| {
            if let Self::Bbr(b) = self {
                if first {
                    b.save_state();
                    first = false;
                }
                b.lost_packet(now, delivered, loss);
            }
        }
    }

    /// True if the controller is deliberately underfilling the pipe (ProbeRTT).
    pub fn on_ack(&mut self, ev: &CcAck) -> bool {
        debug_assert!(ev.path.min_rtt <= ev.srtt);
        debug_assert!(ev.path.in_flight <= ev.snd_nxt.wrapping_sub(ev.snd_una).saturating_mul(2));
        match self {
            Cc::Cubic(c) => c.on_ack(ev),
            Cc::Bbr(b) => return b.on_ack(ev),
            #[cfg(test)]
            Cc::Reno(r) => {
                if !ev.cwnd_limited || ev.in_recovery() {
                    return false;
                }
                if r.cwnd < r.ssthresh {
                    r.cwnd = r.cwnd.saturating_add(ev.bytes.min(2 * ev.path.mss));
                } else {
                    r.credit += u64::from(ev.bytes) * u64::from(ev.path.mss);
                    let add = (r.credit / u64::from(r.cwnd.max(1))) as u32;
                    r.credit %= u64::from(r.cwnd.max(1));
                    r.cwnd = r.cwnd.saturating_add(add);
                }
            }
        }
        false
    }

    /// One congestion event per recovery episode, or a repaired tail loss.
    pub fn on_loss(&mut self, path: &CcEvent, newly_lost: u32) {
        let mss = path.mss;
        match self {
            Cc::Cubic(c) => c.on_loss(mss),
            Cc::Bbr(b) => b.enter_recovery(path, newly_lost),
            #[cfg(test)]
            Cc::Reno(r) => {
                r.ssthresh = (r.cwnd / 2).max(2 * mss);
                r.cwnd = r.ssthresh;
                r.credit = 0;
            }
        }
    }

    /// `first` is the first timeout of the episode; later ones keep the threshold.
    pub fn on_rto(&mut self, path: &CcEvent, first: bool, newly_lost: u32) {
        let mss = path.mss;
        match self {
            Cc::Cubic(c) => c.on_rto(mss, first),
            Cc::Bbr(b) => b.enter_recovery(path, newly_lost),
            #[cfg(test)]
            Cc::Reno(r) => {
                if first {
                    r.ssthresh = (r.cwnd / 2).max(2 * mss);
                }
                r.cwnd = mss;
                r.credit = 0;
            }
        }
    }

    pub fn restart_after_rto(&mut self, mss: u32) {
        match self {
            Cc::Cubic(c) => c.restart_idle(initial_window(mss)),
            Cc::Bbr(_) => {} // BBR restarts on a delivery bubble, not the RTO clock.
            #[cfg(test)]
            Cc::Reno(r) => r.cwnd = r.cwnd.min(initial_window(mss)),
        }
    }

    /// What a spurious congestion event must give back.
    pub fn snapshot(&self) -> Snapshot {
        match self {
            Cc::Cubic(c) => c.snapshot(),
            Cc::Bbr(_) => Snapshot::default(),
            #[cfg(test)]
            Cc::Reno(r) => Snapshot {
                cwnd: r.cwnd,
                ssthresh: r.ssthresh,
                w_max: 0,
                cwnd_prior: 0,
            },
        }
    }

    /// Spurious congestion event: back to the state saved before it (RFC 4015 §3.2), but never
    /// below what slow start has regrown meanwhile.
    pub fn undo(&mut self, saved: Snapshot, delivered: u64) {
        match self {
            Cc::Cubic(c) => c.restore(saved),
            Cc::Bbr(b) => b.undo(delivered),
            #[cfg(test)]
            Cc::Reno(r) => {
                r.cwnd = r.cwnd.max(saved.cwnd);
                r.ssthresh = saved.ssthresh;
                r.credit = 0;
            }
        }
    }
}

pub fn initial_window(mss: u32) -> u32 {
    (10 * mss).min((2 * mss).max(14600))
}

