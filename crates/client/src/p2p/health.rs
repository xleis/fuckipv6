use fuckipv6_common::FallbackThreshold;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

const BANDWIDTH_WINDOW: Duration = Duration::from_secs(30);
const TRAFFIC_BUCKET_COUNT: usize = 31;
const TRAFFIC_WINDOW_SECS: u64 = 30;
const TRAFFIC_BUCKET_GENERATION_SHIFT: u32 = 32;
/// Byte counts are packed into the low 32 bits of each one-second bucket and
/// saturate at `u32::MAX`. Saturation only bounds the precision of the reported
/// bandwidth; activity and probe health use separate state.
const TRAFFIC_BUCKET_VALUE_MASK: u64 = u32::MAX as u64;
const NANOS_PER_SEC: u64 = 1_000_000_000;
const NO_ACTIVITY: u64 = 0;

/// A probe is only considered lost after enough time has passed for an
/// answered round trip on the current path. Slow links keep responding for
/// several RTTs, so treating them as lost after one second fabricates loss
/// exactly when latency is high.
fn effective_loss_grace(response_grace: Duration, rtt_us: Option<u64>) -> Duration {
    let rtt_grace = rtt_us
        .map(|rtt_us| Duration::from_micros(rtt_us.saturating_mul(3)))
        .unwrap_or_default();
    response_grace.max(rtt_grace)
}

#[derive(Debug, Clone)]
pub struct ConnectionHealthSnapshot {
    pub rtt_us: Option<u64>,
    pub rtt_variation_us: Option<u64>,
    pub loss_rate: f32,
    pub bandwidth_bps: u64,
    pub probes_sent: u64,
    pub probes_acked: u64,
    pub window_probes: usize,
    pub window_lost: usize,
    pub probe_success_rate: f32,
    pub last_activity_secs: Option<u64>,
    pub last_success_secs: Option<u64>,
    pub remote_quality: Option<RemoteQualitySnapshot>,
    pub healthy: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct RemoteQualitySnapshot {
    pub rtt_us: u64,
    pub loss_rate: f32,
    pub bandwidth_bps: u64,
    pub age_secs: u64,
}

#[derive(Debug)]
pub(crate) struct PeerHealth {
    traffic: TrafficWindow,
    probes: Mutex<ProbeHealth>,
}

#[derive(Debug)]
struct ProbeHealth {
    window_size: usize,
    samples: VecDeque<ProbeSample>,
    probes_sent: u64,
    probes_acked: u64,
    rtt_us: Option<u64>,
    last_success: Option<Instant>,
    remote_quality: Option<RemoteQuality>,
}

#[derive(Debug)]
struct TrafficWindow {
    started_at: Instant,
    last_activity_nanos: AtomicU64,
    buckets: [AtomicU64; TRAFFIC_BUCKET_COUNT],
    first_seen: [AtomicU64; TRAFFIC_BUCKET_COUNT],
}

#[derive(Debug, Clone, Copy)]
struct ProbeSample {
    timestamp: u64,
    ack_rtt_us: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
struct RemoteQuality {
    rtt_us: u64,
    loss_rate: f32,
    bandwidth_bps: u64,
    received_at: Instant,
}

impl PeerHealth {
    pub(crate) fn new(window_size: usize) -> Self {
        Self {
            traffic: TrafficWindow::new(),
            probes: Mutex::new(ProbeHealth::new(window_size)),
        }
    }

    pub(crate) fn record_inbound(&self) {
        self.traffic.record_inbound();
    }

    /// Payload accounting is lock-free. Each packet performs a small fixed set
    /// of atomic updates for activity, first-seen, and byte buckets;
    /// probe/RTT/quality state is only touched on the low-frequency control
    /// path.
    pub(crate) fn record_payload(&self, bytes: usize) {
        self.traffic.record_payload(bytes);
    }

    pub(crate) fn record_remote_quality(&self, rtt_us: u64, loss_rate: f32, bandwidth_bps: u64) {
        self.traffic.record_inbound();
        self.probes().remote_quality = Some(RemoteQuality {
            rtt_us,
            loss_rate: loss_rate.clamp(0.0, 1.0),
            bandwidth_bps,
            received_at: Instant::now(),
        });
    }

    pub(crate) fn record_probe_sent(&self, timestamp: u64) {
        let mut probes = self.probes();
        probes.probes_sent += 1;
        probes.samples.push_back(ProbeSample {
            timestamp,
            ack_rtt_us: None,
        });

        while probes.samples.len() > probes.window_size {
            probes.samples.pop_front();
        }
    }

    /// Start a new health window after the active direct transport changes.
    /// Cumulative counters remain monotonic, while old UDP losses no longer
    /// make a newly established TCP path look unhealthy.
    pub(crate) fn reset_probe_window(&self) {
        let mut probes = self.probes();
        probes.samples.clear();
        probes.rtt_us = None;
        probes.remote_quality = None;
    }

    pub(crate) fn record_probe_response(&self, timestamp: u64, rtt_us: u64) {
        self.traffic.record_inbound();
        let mut probes = self.probes();

        let mut newly_acked = false;
        if let Some(sample) = probes
            .samples
            .iter_mut()
            .rev()
            .find(|sample| sample.timestamp == timestamp)
        {
            if sample.ack_rtt_us.is_none() {
                sample.ack_rtt_us = Some(rtt_us);
                newly_acked = true;
            }
        }

        if newly_acked {
            probes.probes_acked += 1;
        }

        probes.last_success = Some(Instant::now());
        probes.rtt_us = Some(match probes.rtt_us {
            Some(previous) => (previous * 7 + rtt_us) / 8,
            None => rtt_us,
        });
    }

    pub(crate) fn snapshot(
        &self,
        now_micros: u64,
        response_grace: Duration,
        threshold: &FallbackThreshold,
    ) -> ConnectionHealthSnapshot {
        let now_nanos = self.traffic.elapsed_nanos();
        let probes = self.probes();
        let loss_grace = effective_loss_grace(response_grace, probes.rtt_us);
        let (window_probes, window_lost, loss_rate) = probes.window_loss(now_micros, loss_grace);
        let probe_success_rate = if window_probes == 0 {
            0.0
        } else {
            1.0 - loss_rate
        };
        let healthy = self.is_healthy_from_state(&probes, now_micros, loss_grace, threshold);

        ConnectionHealthSnapshot {
            rtt_us: probes.rtt_us,
            rtt_variation_us: probes.rtt_variation_us(),
            loss_rate,
            bandwidth_bps: self.traffic.bandwidth_bps(now_nanos),
            probes_sent: probes.probes_sent,
            probes_acked: probes.probes_acked,
            window_probes,
            window_lost,
            probe_success_rate,
            last_activity_secs: self
                .traffic
                .last_activity_age_nanos(now_nanos)
                .map(|age| age / NANOS_PER_SEC),
            last_success_secs: probes
                .last_success
                .map(|instant| instant.elapsed().as_secs()),
            remote_quality: probes.remote_quality.map(|quality| quality.snapshot()),
            healthy,
        }
    }

    fn is_healthy_from_state(
        &self,
        probes: &ProbeHealth,
        now_micros: u64,
        loss_grace: Duration,
        threshold: &FallbackThreshold,
    ) -> bool {
        let now_nanos = self.traffic.elapsed_nanos();
        let Some(last_activity_age) = self.traffic.last_activity_age_nanos(now_nanos) else {
            return false;
        };

        if last_activity_age > threshold.timeout_secs.saturating_mul(NANOS_PER_SEC) {
            return false;
        }

        if let Some(rtt_us) = probes.rtt_us {
            if rtt_us > threshold.max_rtt_ms.saturating_mul(1000) {
                return false;
            }
        }

        let (eligible_probes, _, loss_rate) = probes.window_loss(now_micros, loss_grace);
        !(eligible_probes > 0 && loss_rate > threshold.max_loss_rate)
    }

    fn probes(&self) -> MutexGuard<'_, ProbeHealth> {
        self.probes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl ProbeHealth {
    fn new(window_size: usize) -> Self {
        Self {
            window_size: window_size.max(1),
            samples: VecDeque::with_capacity(window_size.max(1)),
            probes_sent: 0,
            probes_acked: 0,
            rtt_us: None,
            last_success: None,
            remote_quality: None,
        }
    }

    fn rtt_variation_us(&self) -> Option<u64> {
        let mut samples = self.samples.iter().filter_map(|probe| probe.ack_rtt_us);
        let mut previous = samples.next()?;
        let mut total = 0u64;
        let mut pairs = 0;
        for next in samples {
            total = total.saturating_add(previous.abs_diff(next));
            previous = next;
            pairs += 1;
        }
        // At least three real probe responses; an empty window isn't zero jitter.
        (pairs >= 2).then(|| total / pairs)
    }

    fn window_loss(&self, now_micros: u64, response_grace: Duration) -> (usize, usize, f32) {
        let grace_micros = response_grace.as_micros() as u64;
        let mut eligible = 0usize;
        let mut lost = 0usize;

        for probe in &self.samples {
            let expired = probe
                .timestamp
                .checked_add(grace_micros)
                .map(|deadline| deadline <= now_micros)
                .unwrap_or(true);

            if probe.ack_rtt_us.is_some() || expired {
                eligible += 1;
                if probe.ack_rtt_us.is_none() {
                    lost += 1;
                }
            }
        }

        let loss_rate = if eligible == 0 {
            0.0
        } else {
            lost as f32 / eligible as f32
        };

        (eligible, lost, loss_rate)
    }
}

impl TrafficWindow {
    fn new() -> Self {
        Self {
            started_at: Instant::now(),
            last_activity_nanos: AtomicU64::new(NO_ACTIVITY),
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            first_seen: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    fn record_inbound(&self) {
        let now_nanos = self.elapsed_nanos();
        self.record_inbound_at(now_nanos);
    }

    fn record_payload(&self, bytes: usize) {
        let now_nanos = self.elapsed_nanos();
        self.record_payload_at(now_nanos, bytes);
    }

    fn record_payload_at(&self, now_nanos: u64, bytes: usize) {
        self.record_inbound_at(now_nanos);
        let bytes = u64::try_from(bytes)
            .unwrap_or(u64::MAX)
            .min(TRAFFIC_BUCKET_VALUE_MASK);
        self.record_bytes_at(now_nanos, bytes);
    }

    fn record_inbound_at(&self, now_nanos: u64) {
        // Store activity as `now + 1` so zero remains the no-activity sentinel
        // while fetch_max prevents a stale concurrent update from moving back.
        self.last_activity_nanos
            .fetch_max(now_nanos.saturating_add(1), Ordering::Release);
    }

    fn record_bytes_at(&self, now_nanos: u64, bytes: u64) {
        let now_secs = now_nanos / NANOS_PER_SEC;
        let generation = (now_secs as u32 as u64) << TRAFFIC_BUCKET_GENERATION_SHIFT;
        let bucket_index = now_secs as usize % TRAFFIC_BUCKET_COUNT;

        // Publish the first packet in this one-second bucket before publishing
        // bytes. A concurrent snapshot may briefly observe zero bytes, but it can
        // never attribute bytes from an earlier generation to this bucket.
        let first_value = generation | ((now_nanos % NANOS_PER_SEC) + 1);
        let first = &self.first_seen[bucket_index];
        loop {
            let current = first.load(Ordering::Relaxed);
            let already_set = current >> TRAFFIC_BUCKET_GENERATION_SHIFT == now_secs as u32 as u64
                && current & TRAFFIC_BUCKET_VALUE_MASK != 0;
            if already_set {
                break;
            }
            if first
                .compare_exchange_weak(current, first_value, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                break;
            }
        }

        let bucket = &self.buckets[bucket_index];
        loop {
            let current = bucket.load(Ordering::Relaxed);
            let current_bytes =
                if current >> TRAFFIC_BUCKET_GENERATION_SHIFT == now_secs as u32 as u64 {
                    current & TRAFFIC_BUCKET_VALUE_MASK
                } else {
                    0
                };
            let next_bytes = current_bytes
                .saturating_add(bytes)
                .min(TRAFFIC_BUCKET_VALUE_MASK);
            let next = generation | next_bytes;
            if bucket
                .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                break;
            }
        }
    }

    fn elapsed_nanos(&self) -> u64 {
        self.started_at
            .elapsed()
            .as_nanos()
            .min(u128::from(u64::MAX)) as u64
    }

    fn last_activity_age_nanos(&self, now_nanos: u64) -> Option<u64> {
        let last_activity = self.last_activity_nanos.load(Ordering::Acquire);
        (last_activity != NO_ACTIVITY)
            .then(|| now_nanos.saturating_sub(last_activity.saturating_sub(1)))
    }

    fn bandwidth_bps(&self, now_nanos: u64) -> u64 {
        let Some((bytes, oldest_first_seen)) = self.traffic_in_window(now_nanos) else {
            return 0;
        };
        if bytes == 0 {
            return 0;
        }

        let elapsed_secs = now_nanos
            .saturating_sub(oldest_first_seen)
            .max(NANOS_PER_SEC)
            / NANOS_PER_SEC;
        bytes.saturating_mul(8) / elapsed_secs
    }

    /// Return bytes and the timestamp of the first retained packet. The 31
    /// one-second buckets cover the inclusive 30-second window without a
    /// per-packet collection or lock.
    fn traffic_in_window(&self, now_nanos: u64) -> Option<(u64, u64)> {
        let now_secs = now_nanos / NANOS_PER_SEC;
        let window_nanos = BANDWIDTH_WINDOW.as_nanos() as u64;
        let mut bytes = 0u64;
        let mut oldest = None;

        for age in 0..=TRAFFIC_WINDOW_SECS {
            let Some(secs) = now_secs.checked_sub(age) else {
                break;
            };
            let index = secs as usize % TRAFFIC_BUCKET_COUNT;
            let first = self.first_seen[index].load(Ordering::Relaxed);
            if first >> TRAFFIC_BUCKET_GENERATION_SHIFT != secs as u32 as u64
                || first & TRAFFIC_BUCKET_VALUE_MASK == 0
            {
                continue;
            }

            let offset_nanos = (first & TRAFFIC_BUCKET_VALUE_MASK) - 1;
            let first_seen = secs.saturating_mul(NANOS_PER_SEC) + offset_nanos;
            if now_nanos.saturating_sub(first_seen) > window_nanos {
                continue;
            }

            let bucket = self.buckets[index].load(Ordering::Relaxed);
            if bucket >> TRAFFIC_BUCKET_GENERATION_SHIFT != secs as u32 as u64
                || bucket & TRAFFIC_BUCKET_VALUE_MASK == 0
            {
                continue;
            }
            bytes = bytes.saturating_add(bucket & TRAFFIC_BUCKET_VALUE_MASK);
            oldest = Some(oldest.map_or(first_seen, |current: u64| current.min(first_seen)));
        }

        oldest.map(|oldest| (bytes, oldest))
    }
}

impl RemoteQuality {
    fn snapshot(self) -> RemoteQualitySnapshot {
        RemoteQualitySnapshot {
            rtt_us: self.rtt_us,
            loss_rate: self.loss_rate,
            bandwidth_bps: self.bandwidth_bps,
            age_secs: self.received_at.elapsed().as_secs(),
        }
    }
}
