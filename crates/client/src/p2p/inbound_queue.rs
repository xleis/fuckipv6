//! Bounded ingress queue for authenticated client data.
//!
//! Secure-session control frames are handled by the UDP dispatcher before this
//! queue and therefore cannot be displaced by a data burst. Ordinary data uses
//! drop-newest admission: once the bounded channel is full, the arriving packet
//! is released and counted instead of growing memory without limit.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, Notify};

use super::connection::InboundPacket;

pub(crate) const DEFAULT_INBOUND_QUEUE_CAPACITY: usize = 1024;
pub(crate) const MAX_INBOUND_QUEUE_CAPACITY: usize = 65_536;
pub(crate) const MAX_INBOUND_QUEUE_BYTES: u64 = 64 * 1024 * 1024;
const QUEUE_BUDGET_BYTES_PER_PACKET: u64 = 65_536;

pub(crate) fn queue_byte_budget_for_capacity(capacity: usize) -> u64 {
    (capacity as u64)
        .saturating_mul(QUEUE_BUDGET_BYTES_PER_PACKET)
        .min(MAX_INBOUND_QUEUE_BYTES)
}

/// Point-in-time bounded ingress queue counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InboundQueueMetrics {
    pub capacity: usize,
    /// Retained backing-allocation byte budget.
    pub max_bytes: u64,
    pub depth: u64,
    pub max_depth: u64,
    /// Retained backing-allocation bytes currently queued.
    pub depth_bytes: u64,
    pub max_depth_bytes: u64,
    pub enqueued: u64,
    /// Retained backing-allocation bytes accepted by the queue.
    pub enqueued_bytes: u64,
    pub dequeued: u64,
    /// Retained backing-allocation bytes released after dequeue.
    pub dequeued_bytes: u64,
    /// Newest data packets dropped because the packet-count limit was full.
    pub dropped_full: u64,
    /// Newest data packets dropped because the byte budget was full.
    pub dropped_byte_full: u64,
    /// Enqueue attempts rejected because the receive side was shut down.
    pub rejected_closed: u64,
    /// Secure control frames handled before the data queue.
    pub control_frames_bypassed: u64,
    /// Consumer receive attempts that found the queue empty and had to wait.
    pub consumer_waits: u64,
}

impl InboundQueueMetrics {
    pub fn drop_rate(self) -> f64 {
        let dropped = self.dropped_full.saturating_add(self.dropped_byte_full);
        let offered = self.enqueued.saturating_add(dropped);
        if offered == 0 {
            0.0
        } else {
            dropped as f64 / offered as f64
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct InboundQueueStats {
    capacity: AtomicUsize,
    max_bytes: AtomicU64,
    depth: AtomicU64,
    max_depth: AtomicU64,
    depth_bytes: AtomicU64,
    max_depth_bytes: AtomicU64,
    enqueued: AtomicU64,
    enqueued_bytes: AtomicU64,
    dequeued: AtomicU64,
    dequeued_bytes: AtomicU64,
    dropped_full: AtomicU64,
    dropped_byte_full: AtomicU64,
    rejected_closed: AtomicU64,
    control_frames_bypassed: AtomicU64,
    consumer_waits: AtomicU64,
    space_available: Notify,
}

impl InboundQueueStats {
    fn with_limits(capacity: usize, max_bytes: u64) -> Arc<Self> {
        Arc::new(Self {
            capacity: AtomicUsize::new(capacity),
            max_bytes: AtomicU64::new(max_bytes),
            ..Self::default()
        })
    }

    pub(crate) fn metrics(&self) -> InboundQueueMetrics {
        InboundQueueMetrics {
            capacity: self.capacity.load(Ordering::Relaxed),
            max_bytes: self.max_bytes.load(Ordering::Relaxed),
            depth: self.depth.load(Ordering::Relaxed),
            max_depth: self.max_depth.load(Ordering::Relaxed),
            depth_bytes: self.depth_bytes.load(Ordering::Relaxed),
            max_depth_bytes: self.max_depth_bytes.load(Ordering::Relaxed),
            enqueued: self.enqueued.load(Ordering::Relaxed),
            enqueued_bytes: self.enqueued_bytes.load(Ordering::Relaxed),
            dequeued: self.dequeued.load(Ordering::Relaxed),
            dequeued_bytes: self.dequeued_bytes.load(Ordering::Relaxed),
            dropped_full: self.dropped_full.load(Ordering::Relaxed),
            dropped_byte_full: self.dropped_byte_full.load(Ordering::Relaxed),
            rejected_closed: self.rejected_closed.load(Ordering::Relaxed),
            control_frames_bypassed: self.control_frames_bypassed.load(Ordering::Relaxed),
            consumer_waits: self.consumer_waits.load(Ordering::Relaxed),
        }
    }

    fn try_reserve_bytes(&self, bytes: u64) -> bool {
        let max = self.max_bytes.load(Ordering::Relaxed);
        let mut current = self.depth_bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(bytes) else {
                return false;
            };
            if next > max {
                return false;
            }
            match self.depth_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.max_depth_bytes.fetch_max(next, Ordering::AcqRel);
                    return true;
                }
                Err(observed) => current = observed,
            }
        }
    }

    fn release_bytes(&self, bytes: u64) {
        self.depth_bytes.fetch_sub(bytes, Ordering::AcqRel);
    }

    fn try_reserve_depth(&self, count: u64) -> bool {
        let capacity = self.capacity.load(Ordering::Relaxed) as u64;
        let mut current = self.depth.load(Ordering::Acquire);
        loop {
            let next = current + count;
            if next > capacity {
                return false;
            }
            match self.depth.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.max_depth.fetch_max(next, Ordering::Relaxed);
                    return true;
                }
                Err(observed) => current = observed,
            }
        }
    }

    fn record_enqueued(&self, count: u64, bytes: u64) {
        self.enqueued.fetch_add(count, Ordering::Relaxed);
        self.enqueued_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    fn record_dequeued(&self, count: u64, bytes: u64) {
        self.dequeued.fetch_add(count, Ordering::Relaxed);
        self.dequeued_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.depth.fetch_sub(count, Ordering::AcqRel);
        self.release_bytes(bytes);
        self.space_available.notify_one();
    }
}

enum QueueEntry {
    Packet(InboundPacket),
    Batch(Vec<InboundPacket>),
}

/// Cloneable producer. Cloning it does not create another consumer.
#[derive(Clone)]
pub(crate) struct InboundQueueSender {
    tx: mpsc::Sender<QueueEntry>,
    stats: Arc<InboundQueueStats>,
}

impl InboundQueueSender {
    /// Drop-newest admission for ordinary data.
    pub(crate) fn try_send(&self, packet: InboundPacket) -> bool {
        let bytes = packet.retained_len() as u64;
        match self.enqueue(QueueEntry::Packet(packet), 1, bytes) {
            Ok(()) => true,
            Err((_, reason)) => {
                match reason {
                    Rejected::Bytes => &self.stats.dropped_byte_full,
                    Rejected::Full => &self.stats.dropped_full,
                    Rejected::Closed => &self.stats.rejected_closed,
                }
                .fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Wait for bounded queue capacity instead of discarding authenticated
    /// direct-path data. TCP can then apply natural backpressure, while the
    /// queue's packet and retained-byte limits remain strict.
    pub(crate) async fn send_batch_wait(&self, packets: Vec<InboundPacket>) -> usize {
        let mut pending = packets.into_iter().peekable();
        let mut delivered_bytes = 0usize;

        while pending.peek().is_some() {
            let capacity = self.stats.capacity.load(Ordering::Relaxed).max(1);
            let max_bytes = self.stats.max_bytes.load(Ordering::Relaxed);
            let mut batch = Vec::with_capacity(capacity.min(128));
            let mut retained_bytes = 0u64;

            while batch.len() < capacity {
                let Some(packet) = pending.peek() else {
                    break;
                };
                let packet_bytes = packet.retained_len() as u64;
                if retained_bytes.saturating_add(packet_bytes) > max_bytes {
                    if batch.is_empty() {
                        pending.next();
                        self.stats.dropped_byte_full.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    break;
                }
                retained_bytes += packet_bytes;
                batch.push(pending.next().expect("peeked packet is present"));
            }

            if batch.is_empty() {
                continue;
            }

            let count = batch.len() as u64;
            let packet_bytes = batch.iter().map(InboundPacket::len).sum::<usize>();
            let batch = if batch.len() == 1 {
                QueueEntry::Packet(batch.into_iter().next().expect("one packet"))
            } else {
                QueueEntry::Batch(batch)
            };
            let mut entry = Some(batch);

            loop {
                let notified = self.stats.space_available.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                let permit = match self.tx.clone().reserve_owned().await {
                    Ok(permit) => permit,
                    Err(_) => {
                        self.stats
                            .rejected_closed
                            .fetch_add(count + pending.count() as u64, Ordering::Relaxed);
                        return delivered_bytes;
                    }
                };

                if self.stats.try_reserve_bytes(retained_bytes) {
                    if self.stats.try_reserve_depth(count) {
                        self.stats.record_enqueued(count, retained_bytes);
                        permit.send(entry.take().expect("queue entry is present"));
                        delivered_bytes = delivered_bytes.saturating_add(packet_bytes);
                        break;
                    }
                    self.stats.release_bytes(retained_bytes);
                }

                drop(permit);
                tokio::select! {
                    biased;
                    _ = self.tx.closed() => {
                        self.stats
                            .rejected_closed
                            .fetch_add(count + pending.count() as u64, Ordering::Relaxed);
                        return delivered_bytes;
                    }
                    _ = notified => {}
                }
            }
        }

        delivered_bytes
    }

    fn enqueue(
        &self,
        entry: QueueEntry,
        count: u64,
        bytes: u64,
    ) -> Result<(), (QueueEntry, Rejected)> {
        if !self.stats.try_reserve_bytes(bytes) {
            return Err((entry, Rejected::Bytes));
        }
        if !self.stats.try_reserve_depth(count) {
            self.stats.release_bytes(bytes);
            return Err((entry, Rejected::Full));
        }
        match self.tx.try_send(entry) {
            Ok(()) => {
                self.stats.record_enqueued(count, bytes);
                Ok(())
            }
            Err(error) => {
                self.stats.depth.fetch_sub(count, Ordering::AcqRel);
                self.stats.release_bytes(bytes);
                Err(match error {
                    mpsc::error::TrySendError::Full(entry) => (entry, Rejected::Full),
                    mpsc::error::TrySendError::Closed(entry) => (entry, Rejected::Closed),
                })
            }
        }
    }

    /// Secure-session control is processed inline and never enters this queue.
    pub(crate) fn record_control_frame_bypass(&self) {
        self.stats
            .control_frames_bypassed
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn metrics(&self) -> InboundQueueMetrics {
        self.stats.metrics()
    }
}

enum Rejected {
    Bytes,
    Full,
    Closed,
}

/// Single-consumer receive endpoint.
pub(crate) struct InboundQueueReceiver {
    rx: mpsc::Receiver<QueueEntry>,
    pending: std::vec::IntoIter<InboundPacket>,
    stats: Arc<InboundQueueStats>,
}

impl InboundQueueReceiver {
    fn append(&mut self, entry: QueueEntry, packets: &mut Vec<InboundPacket>, max: usize) {
        match entry {
            QueueEntry::Packet(packet) => packets.push(packet),
            QueueEntry::Batch(batch) => {
                self.pending = batch.into_iter();
                packets.extend(self.pending.by_ref().take(max - packets.len()));
            }
        }
    }

    async fn next_entry(&mut self) -> Option<QueueEntry> {
        match self.rx.try_recv() {
            Ok(entry) => Some(entry),
            Err(mpsc::error::TryRecvError::Empty) => {
                self.stats.consumer_waits.fetch_add(1, Ordering::Relaxed);
                self.rx.recv().await
            }
            Err(mpsc::error::TryRecvError::Disconnected) => None,
        }
    }

    /// Wait only for the first item. The entire drain is cancellation safe
    /// and an undelivered batch suffix continues to count against the budget.
    pub(crate) async fn recv_batch(&mut self, max: usize) -> Option<Vec<InboundPacket>> {
        if max == 0 {
            return None;
        }
        let first = if self.pending.len() == 0 {
            Some(self.next_entry().await?)
        } else {
            None
        };
        let mut packets = Vec::with_capacity(max);
        if let Some(entry) = first {
            self.append(entry, &mut packets, max);
        } else {
            packets.extend(self.pending.by_ref().take(max));
        }
        while packets.len() < max {
            let Ok(entry) = self.rx.try_recv() else { break };
            self.append(entry, &mut packets, max);
        }
        let bytes = packets
            .iter()
            .map(|packet| packet.retained_len() as u64)
            .sum();
        self.stats.record_dequeued(packets.len() as u64, bytes);
        Some(packets)
    }
}

pub(crate) fn channel(
    capacity: usize,
) -> (
    InboundQueueSender,
    InboundQueueReceiver,
    Arc<InboundQueueStats>,
) {
    channel_with_limits(capacity, queue_byte_budget_for_capacity(capacity))
}

fn channel_with_limits(
    capacity: usize,
    max_bytes: u64,
) -> (
    InboundQueueSender,
    InboundQueueReceiver,
    Arc<InboundQueueStats>,
) {
    assert!(capacity > 0, "inbound queue capacity must be non-zero");
    let (tx, rx) = mpsc::channel(capacity);
    let stats = InboundQueueStats::with_limits(capacity, max_bytes);
    (
        InboundQueueSender {
            tx,
            stats: stats.clone(),
        },
        InboundQueueReceiver {
            rx,
            pending: Vec::new().into_iter(),
            stats: stats.clone(),
        },
        stats,
    )
}
