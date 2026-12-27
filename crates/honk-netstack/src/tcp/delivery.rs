//! Byte-based delivery sampling (draft-ietf-ccwg-bbr-07 §4.1.2). The send scoreboard owns
//! the per-transmission snapshots; an ACK needs just the newest one, even across SACK blocks.

use std::time::Duration;

use super::sent::{APP_LIMITED, Acked, Descriptor, EVER_RETRANS};

#[derive(Default)]
#[cfg_attr(test, derive(Debug, Clone, Copy, PartialEq, Eq))]
pub(super) struct Delivery {
    pub(super) delivered: u64,
    delivered_ts: u64,
    first_tx_ts: u64,
    app_limited_until: u64,
}

#[derive(Default, Debug)]
pub struct RateSample {
    /// Interval totals, not the increments on this ACK.
    pub delivered: u64,
    pub prior_delivered: u64,
    pub lost: u32,
    /// Nanoseconds, like the timestamps in the send scoreboard.
    pub send_elapsed: u64,
    pub ack_elapsed: u64,
    pub interval: u64,
    pub prior_in_flight: u32,
    pub tx_in_flight: u32,
    pub newly_lost: u32,
    pub acked_sacked: u32,
    pub rtt: Option<Duration>,
    pub is_app_limited: bool,
    pub retransmitted: bool,
    /// Minimum RTT after processing this ACK, not the earlier value used by RACK.
    pub min_rtt: Duration,
}

impl Delivery {
    pub fn is_app_limited(&self) -> bool {
        self.app_limited_until != 0
    }

    pub fn app_limited(&mut self, flight: u32) {
        self.app_limited_until = self.delivered.saturating_add(u64::from(flight)).max(1);
    }

    /// Common prefix of a send or retransmission run. Each segment adds its own bytes to pipe.
    pub fn stamp(&mut self, now: u64, pipe: u32, lost: u32) -> Descriptor {
        if pipe == 0 {
            self.first_tx_ts = now;
            self.delivered_ts = now;
        }
        Descriptor {
            end_seq: 0,
            flags: if self.is_app_limited() {
                APP_LIMITED
            } else {
                0
            },
            xmit_ts: now,
            delivered: self.delivered,
            first_tx_ts: self.first_tx_ts,
            delivered_ts: self.delivered_ts,
            tx_in_flight: pipe,
            lost,
        }
    }

    #[inline]
    pub fn sample(
        &mut self,
        info: &Acked,
        prior_in_flight: u32,
        lost_before: u32,
        total_lost: u32,
        rtt: Option<Duration>,
        min_rtt: Duration,
    ) -> RateSample {
        let mut rs = RateSample {
            prior_in_flight,
            newly_lost: total_lost.wrapping_sub(lost_before),
            acked_sacked: info.delivered,
            rtt,
            min_rtt,
            ..RateSample::default()
        };
        let Some(src) = &info.sample else { return rs };
        self.delivered = self.delivered.saturating_add(u64::from(rs.acked_sacked));
        self.delivered_ts = info.now;
        self.first_tx_ts = src.xmit_ts;
        if self.delivered > self.app_limited_until {
            self.app_limited_until = 0;
        }
        rs.prior_delivered = src.delivered;
        rs.delivered = self.delivered.saturating_sub(rs.prior_delivered);
        rs.lost = total_lost.wrapping_sub(src.lost);
        rs.tx_in_flight = src.tx_in_flight;
        rs.is_app_limited = src.flags & APP_LIMITED != 0;
        rs.retransmitted = src.flags & EVER_RETRANS != 0;
        rs.send_elapsed = src.xmit_ts.saturating_sub(src.first_tx_ts);
        rs.ack_elapsed = info.now.saturating_sub(src.delivered_ts);
        rs.interval = rs.send_elapsed.max(rs.ack_elapsed);
        rs
    }
}

impl RateSample {
    /// Bytes per second. A compressed or empty ACK gives no rate, not a zero-rate sample.
    pub fn delivery_rate(&self) -> Option<u64> {
        self.rate_with_floor(self.min_rtt.as_nanos())
    }

    pub(super) fn rate_with_floor(&self, floor_ns: u128) -> Option<u64> {
        if self.delivered == 0 || self.interval == 0 || u128::from(self.interval) < floor_ns {
            return None;
        }
        if let Some(bytes_ns) = self.delivered.checked_mul(1_000_000_000) {
            return Some(bytes_ns / self.interval);
        }
        let rate = u128::from(self.delivered) * 1_000_000_000 / u128::from(self.interval);
        Some(rate.min(u128::from(u64::MAX)) as u64)
    }
}

