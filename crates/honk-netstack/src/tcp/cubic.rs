//! CUBIC (RFC 9438) in fixed point with HyStart++ (RFC 9406) slow start.
//!
//! Windows in the cubic equations are in segments; only time needs fractions, kept as seconds
//! with 10 fractional bits (Linux's resolution). No floating point: the constants are exact
//! rationals (beta 7/10, C 2/5, alpha 9/17).

use std::time::{Duration, Instant};

use super::cc::{CcAck, Snapshot};
use super::seq;

const FRAC: u32 = 10;
/// `K^3 = (w_max - cwnd) / C`; with `K` in Q10 that is `(w_max - cwnd) * 5/2 * 2^30`.
const K_CUBE_PER_SEGMENT: u128 = (5u128 << (3 * FRAC)) / 2;

/// RFC 9406 §4.2.
const MIN_RTT_THRESH_US: u32 = 4_000;
const MAX_RTT_THRESH_US: u32 = 16_000;
const MIN_RTT_DIVISOR: u32 = 8;
const N_RTT_SAMPLE: u8 = 8;
const CSS_GROWTH_DIVISOR: u32 = 4;
const CSS_ROUNDS: u8 = 5;
/// Linux `hystart_low_window`: below this, RTT jitter outweighs queueing.
const HYSTART_LOW_WINDOW_SEGMENTS: u32 = 16;
/// RFC 9406 `L`: slow-start growth per ACK is capped at this many segments.
const SLOW_START_LIMIT: u32 = 8;

pub struct Cubic {
    cwnd: u32,
    ssthresh: u32,
    /// Window (segments) at the last congestion event, after fast convergence.
    w_max: u32,
    /// `K` in Q10 seconds: time for the cubic to climb back to `w_max`.
    k: u32,
    /// Window (segments) before the last reduction; where the Reno-friendly slope flattens.
    cwnd_prior: u32,
    /// Reno-friendly estimate, in segments.
    w_est: u32,
    epoch: Option<Instant>,
    cubic_credit: u32,
    est_credit: u32,
    hystart: HyStart,
}

#[derive(Default)]
struct HyStart {
    window_end: Option<u32>,
    // Microseconds: they only ever compare RTTs, and 32 bits keep the idle flow small.
    last_round_min: Option<u32>,
    current_min: Option<u32>,
    samples: u8,
    css_baseline: Option<u32>,
    css_rounds: u8,
}

fn cbrt(v: u128) -> u64 {
    if v == 0 {
        return 0;
    }
    let mut x = 1u128 << (128 - v.leading_zeros()).div_ceil(3);
    loop {
        let next = (2 * x + v / (x * x)) / 3;
        if next >= x {
            return x as u64;
        }
        x = next;
    }
}

fn q10(d: Duration) -> u64 {
    ((d.as_nanos() << FRAC) / 1_000_000_000).min(u128::from(u64::MAX)) as u64
}

impl Cubic {
    pub fn new(cwnd: u32) -> Cubic {
        Cubic {
            cwnd,
            ssthresh: u32::MAX,
            w_max: 0,
            k: 0,
            cwnd_prior: 0,
            w_est: 0,
            epoch: None,
            cubic_credit: 0,
            est_credit: 0,
            hystart: HyStart::default(),
        }
    }

    pub fn cwnd(&self) -> u32 {
        self.cwnd
    }

    pub fn ssthresh(&self) -> u32 {
        self.ssthresh
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            cwnd: self.cwnd,
            ssthresh: self.ssthresh,
            w_max: self.w_max,
            cwnd_prior: self.cwnd_prior,
        }
    }

    pub fn restore(&mut self, s: Snapshot) {
        self.cwnd = self.cwnd.max(s.cwnd);
        self.ssthresh = s.ssthresh;
        self.w_max = s.w_max;
        self.cwnd_prior = s.cwnd_prior;
        self.epoch = None;
        self.cubic_credit = 0;
        self.est_credit = 0;
    }

    pub fn restart_idle(&mut self, initial: u32) {
        self.cwnd = self.cwnd.min(initial);
        self.epoch = None;
        // A finished HyStart++ exit must not survive the restart: its stale CSS round count
        // would end the next slow start at the initial window.
        self.hystart = HyStart::default();
    }

    /// W_cubic(t) in segments.
    fn w_cubic(&self, t: u64) -> u32 {
        let diff = u128::from(t.abs_diff(u64::from(self.k)));
        // C * diff^3 / 2^30 with C = 2/5.
        let delta =
            ((2 * diff * diff * diff) / (5u128 << (3 * FRAC))).min(u128::from(u32::MAX)) as u32;
        if t < u64::from(self.k) {
            self.w_max.saturating_sub(delta)
        } else {
            self.w_max.saturating_add(delta)
        }
    }

    pub fn on_ack(&mut self, ev: &CcAck) {
        self.hystart_ack(ev.snd_una, ev.snd_nxt, ev.path.mss, ev.sample.rtt);
        if !ev.cwnd_limited || ev.in_recovery() || ev.bytes == 0 {
            return;
        }
        if self.cwnd < self.ssthresh {
            let mut inc = ev.bytes.min(SLOW_START_LIMIT * ev.path.mss);
            if self.hystart.css_baseline.is_some() {
                inc = (inc / CSS_GROWTH_DIVISOR).max(1);
            }
            self.cwnd = self.cwnd.saturating_add(inc);
            if self.cwnd < self.ssthresh {
                return;
            }
            // Bytes beyond ssthresh belong to congestion avoidance.
            let over = self.cwnd - self.ssthresh;
            self.cwnd = self.ssthresh;
            if over == 0 {
                return;
            }
            self.congestion_avoidance(ev, over);
            return;
        }
        self.congestion_avoidance(ev, ev.bytes);
    }

    fn congestion_avoidance(&mut self, ev: &CcAck, bytes: u32) {
        let mss = ev.path.mss.max(1);
        let cwnd_seg = (self.cwnd / mss).max(1);
        let epoch = match self.epoch {
            Some(e) => e,
            None => {
                if self.w_max > cwnd_seg {
                    self.k = cbrt(u128::from(self.w_max - cwnd_seg) * K_CUBE_PER_SEGMENT)
                        .min(u64::from(u32::MAX)) as u32;
                } else {
                    // Slow start ended without loss (HyStart++): the plateau is the current window
                    // (RFC 9438 §4.10).
                    self.k = 0;
                    self.w_max = cwnd_seg;
                    self.cwnd_prior = cwnd_seg;
                }
                self.w_est = cwnd_seg;
                self.epoch = Some(ev.path.now);
                ev.path.now
            }
        };
        let t = q10(ev.path.now.saturating_duration_since(epoch)).saturating_add(q10(ev.srtt));
        let target = self
            .w_cubic(t)
            .clamp(cwnd_seg, cwnd_seg.saturating_add(cwnd_seg / 2));
        self.cubic_credit = self.cubic_credit.saturating_add(bytes);
        let mut cubic_seg = cwnd_seg;
        if target > cwnd_seg {
            let per_segment = (cwnd_seg * mss / (target - cwnd_seg)).max(1);
            let inc = (self.cubic_credit / per_segment).min(target - cwnd_seg);
            cubic_seg += inc;
            self.cubic_credit -= (inc * per_segment).min(self.cubic_credit);
        }
        // Reno-friendly region: W_est grows by alpha segments per window, 1 once it has caught up
        // with the pre-reduction window.
        self.est_credit = self.est_credit.saturating_add(bytes);
        let window = if self.w_est >= self.cwnd_prior {
            self.cwnd
        } else {
            self.cwnd / 9 * 17
        }
        .max(1);
        self.w_est = self.w_est.saturating_add(self.est_credit / window);
        self.est_credit %= window;
        // Never below the window already held: `on_loss` leaves `cwnd` between whole segments.
        self.cwnd = cubic_seg.max(self.w_est).saturating_mul(mss).max(self.cwnd);
    }

    /// HyStart++ (RFC 9406): leave slow start early when RTT inflation shows a queue building.
    #[inline]
    pub(super) fn hystart_ack(&mut self, una: u32, nxt: u32, mss: u32, rtt: Option<Duration>) {
        if self.cwnd >= self.ssthresh {
            return;
        }
        let h = &mut self.hystart;
        if h.window_end.is_none_or(|end| seq::ge(una, end)) {
            // A round ends when the data outstanding at its start has been acknowledged.
            if h.window_end.is_some() {
                h.last_round_min = h.current_min.or(h.last_round_min);
                if h.css_baseline.is_some() {
                    h.css_rounds += 1;
                }
            }
            h.window_end = Some(nxt);
            h.current_min = None;
            h.samples = 0;
            if h.css_rounds >= CSS_ROUNDS {
                // Queue confirmed: slow start is over without having lost a packet.
                self.ssthresh = self.cwnd;
                h.css_baseline = None;
                h.css_rounds = 0;
                return;
            }
        }
        if let Some(rtt) = rtt.map(|d| d.as_micros().min(u128::from(u32::MAX)) as u32) {
            h.current_min = Some(h.current_min.map_or(rtt, |m| m.min(rtt)));
            h.samples = h.samples.saturating_add(1);
        }
        let (Some(cur), true) = (h.current_min, h.samples >= N_RTT_SAMPLE) else {
            return;
        };
        if let Some(base) = h.css_baseline {
            if cur < base {
                // The inflation was transient: back to regular slow start.
                h.css_baseline = None;
                h.css_rounds = 0;
            }
        } else if let Some(last) = h.last_round_min
            && self.cwnd >= HYSTART_LOW_WINDOW_SEGMENTS * mss
        {
            let eta = (last / MIN_RTT_DIVISOR).clamp(MIN_RTT_THRESH_US, MAX_RTT_THRESH_US);
            if cur >= last.saturating_add(eta) {
                h.css_baseline = Some(cur);
                h.css_rounds = 0;
            }
        }
    }

    pub fn on_loss(&mut self, mss: u32) {
        let seg = (self.cwnd / mss.max(1)).max(1);
        self.cwnd_prior = seg;
        // Fast convergence (RFC 9438 §4.7): a flow that lost below its old peak yields room.
        self.w_max = if seg < self.w_max { seg * 17 / 20 } else { seg };
        self.ssthresh = (self.cwnd / 10 * 7).max(2 * mss);
        self.cwnd = self.ssthresh;
        self.epoch = None;
        self.cubic_credit = 0;
        self.est_credit = 0;
        self.hystart = HyStart::default();
    }

    pub fn on_rto(&mut self, mss: u32, first: bool) {
        if first {
            self.on_loss(mss);
        }
        self.cwnd = mss;
        self.epoch = None;
        self.hystart = HyStart::default();
    }
}

