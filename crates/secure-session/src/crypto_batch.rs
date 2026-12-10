//! Bounded CPU worker dispatch for multi-packet AEAD operations.
//!
//! Rayon owns the persistent worker threads. A separate in-flight gate ensures
//! that concurrent data-plane callers cannot enqueue an unbounded number of
//! batch jobs: when all slots are occupied the caller uses the serial path,
//! which is safe and observable through [`CryptoBatchMetrics`].

use rayon::ThreadPool;
use rayon::ThreadPoolBuilder;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

const MAX_CONFIGURED_WORKERS: usize = 256;
const DEFAULT_MAX_WORKERS: usize = 8;

static CONFIGURED_WORKERS: AtomicUsize = AtomicUsize::new(0);
static CONFIGURED: AtomicBool = AtomicBool::new(false);
static CONFIG_LOCK: Mutex<()> = Mutex::new(());

/// Snapshot of crypto-worker usage and overload behavior.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CryptoBatchMetrics {
    pub worker_threads: usize,
    pub max_in_flight_jobs: usize,
    pub parallel_jobs: u64,
    pub parallel_packets: u64,
    pub serial_jobs: u64,
    pub overloaded_jobs: u64,
    pub failed_worker_initializations: u64,
}

#[derive(Default)]
struct Metrics {
    parallel_jobs: AtomicU64,
    parallel_packets: AtomicU64,
    serial_jobs: AtomicU64,
    overloaded_jobs: AtomicU64,
}

struct CryptoWorker {
    pool: ThreadPool,
    worker_threads: usize,
    max_in_flight_jobs: usize,
    in_flight: Arc<AtomicUsize>,
    metrics: Metrics,
}

impl CryptoWorker {
    fn new(requested_workers: usize) -> Result<Self, String> {
        let available = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);
        let worker_threads = if requested_workers == 0 {
            available.clamp(1, DEFAULT_MAX_WORKERS)
        } else if requested_workers <= MAX_CONFIGURED_WORKERS {
            requested_workers
        } else {
            return Err(format!(
                "crypto worker count must be 0 or 1..={MAX_CONFIGURED_WORKERS}, got {requested_workers}"
            ));
        };
        tracing::info!(
            requested_workers,
            available_parallelism = available,
            worker_threads,
            "Configured Secure Session AEAD worker pool"
        );
        let pool = ThreadPoolBuilder::new()
            .num_threads(worker_threads)
            .thread_name(|index| format!("fuckipv6-crypto-{index}"))
            .build()
            .map_err(|error| format!("failed to build crypto worker pool: {error}"))?;
        Ok(Self {
            pool,
            worker_threads,
            max_in_flight_jobs: worker_threads,
            in_flight: Arc::new(AtomicUsize::new(0)),
            metrics: Metrics::default(),
        })
    }
}

static WORKER: OnceLock<Result<CryptoWorker, String>> = OnceLock::new();

/// Configure the process-wide data-plane crypto worker count.
///
/// `0` selects `min(available_parallelism, 8)`. A non-zero value is bounded
/// to `1..=256`. Configuration is process-global and first-call-wins because
/// all peers share one persistent pool. Repeating the same request after the
/// pool has started is an accepted no-op so a host can restart its data plane
/// inside one process; a different value is still reported to the caller and
/// never changes established worker state.
pub fn configure_crypto_workers(requested_workers: usize) -> Result<(), String> {
    if requested_workers > MAX_CONFIGURED_WORKERS {
        return Err(format!(
            "crypto worker count must be 0 or 1..={MAX_CONFIGURED_WORKERS}, got {requested_workers}"
        ));
    }
    let _config = CONFIG_LOCK
        .lock()
        .map_err(|_| "crypto worker configuration lock is poisoned".to_string())?;
    if WORKER.get().is_some() {
        // The pool already runs with the configured size. A host that restarts
        // its data plane in the same process repeats the same request, which is
        // a no-op instead of a late reconfiguration.
        return if CONFIGURED_WORKERS.load(Ordering::Acquire) == requested_workers {
            Ok(())
        } else {
            Err("crypto worker pool was initialized before configuration".to_string())
        };
    }
    if CONFIGURED.load(Ordering::Acquire) {
        return if CONFIGURED_WORKERS.load(Ordering::Acquire) == requested_workers {
            Ok(())
        } else {
            Err("crypto worker pool configuration was already set".to_string())
        };
    }
    CONFIGURED_WORKERS.store(requested_workers, Ordering::Release);
    CONFIGURED.store(true, Ordering::Release);
    Ok(())
}

fn worker() -> Option<&'static CryptoWorker> {
    if let Some(result) = WORKER.get() {
        return result.as_ref().ok();
    }
    let _config = CONFIG_LOCK
        .lock()
        .expect("crypto worker configuration lock");
    initialize_worker(&WORKER, || {
        CryptoWorker::new(CONFIGURED_WORKERS.load(Ordering::Acquire))
    })
}

fn initialize_worker(
    slot: &OnceLock<Result<CryptoWorker, String>>,
    build: impl FnOnce() -> Result<CryptoWorker, String>,
) -> Option<&CryptoWorker> {
    slot.get_or_init(|| {
        let result = build();
        if let Err(error) = &result {
            tracing::warn!(%error, "Crypto batches will run on the calling thread. Restart the node to retry worker startup.");
        }
        result
    })
    .as_ref()
    .ok()
}

/// Try to execute one batch job on the persistent pool.
///
/// Returns `None` when the pool cannot run the batch in parallel or every
/// in-flight slot is busy. The caller executes the same operation serially.
pub(crate) fn try_run<R: Send>(job: impl FnOnce() -> R + Send) -> Option<R> {
    let worker = worker()?;
    try_run_on(worker, job)
}

fn try_run_on<R: Send>(worker: &CryptoWorker, job: impl FnOnce() -> R + Send) -> Option<R> {
    // install() blocks the caller. With one worker it adds a cross-thread
    // handoff to each batch without parallelizing any part of that batch.
    if worker.worker_threads == 1 {
        return None;
    }
    acquire_slot(worker)?;
    struct Permit<'a>(&'a AtomicUsize);
    impl Drop for Permit<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }
    let _permit = Permit(&worker.in_flight);
    Some(worker.pool.install(job))
}

fn acquire_slot(worker: &CryptoWorker) -> Option<()> {
    let mut current = worker.in_flight.load(Ordering::Acquire);
    loop {
        if current >= worker.max_in_flight_jobs {
            worker
                .metrics
                .overloaded_jobs
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        match worker.in_flight.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(()),
            Err(observed) => current = observed,
        }
    }
}

pub(crate) fn record_parallel(packets: usize) {
    if let Some(worker) = WORKER.get().and_then(|result| result.as_ref().ok()) {
        worker.metrics.parallel_jobs.fetch_add(1, Ordering::Relaxed);
        worker
            .metrics
            .parallel_packets
            .fetch_add(packets as u64, Ordering::Relaxed);
    }
}

pub(crate) fn record_serial() {
    if let Some(worker) = WORKER.get().and_then(|result| result.as_ref().ok()) {
        worker.metrics.serial_jobs.fetch_add(1, Ordering::Relaxed);
    }
}

/// Return current worker usage, or zeroes if initialization has not happened.
pub fn crypto_batch_metrics() -> CryptoBatchMetrics {
    let failed = WORKER.get().is_some_and(Result::is_err);
    let Some(worker) = WORKER.get().and_then(|result| result.as_ref().ok()) else {
        return CryptoBatchMetrics {
            failed_worker_initializations: u64::from(failed),
            ..CryptoBatchMetrics::default()
        };
    };
    CryptoBatchMetrics {
        worker_threads: worker.worker_threads,
        max_in_flight_jobs: worker.max_in_flight_jobs,
        parallel_jobs: worker.metrics.parallel_jobs.load(Ordering::Relaxed),
        parallel_packets: worker.metrics.parallel_packets.load(Ordering::Relaxed),
        serial_jobs: worker.metrics.serial_jobs.load(Ordering::Relaxed),
        overloaded_jobs: worker.metrics.overloaded_jobs.load(Ordering::Relaxed),
        failed_worker_initializations: 0,
    }
}

/// Whether a batch can use multiple crypto workers at its current size.
pub fn parallel_threshold_reached(packet_count: usize, plaintext_bytes: usize) -> bool {
    packet_count >= 4
        && plaintext_bytes >= 4096
        && worker().is_some_and(|worker| worker.worker_threads > 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_worker_count_uses_available_parallelism_with_a_cap() {
        let available = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);
        let worker = CryptoWorker::new(0).expect("create automatic crypto worker");
        assert_eq!(
            worker.worker_threads,
            available.clamp(1, DEFAULT_MAX_WORKERS)
        );
    }

    #[test]
    fn startup_failure_is_retained_and_a_fresh_pool_can_start() {
        let failed = OnceLock::new();
        assert!(initialize_worker(&failed, || Err("thread limit reached".into())).is_none());
        assert_eq!(
            failed.get().unwrap().as_ref().err().unwrap(),
            "thread limit reached"
        );
        assert!(initialize_worker(&failed, || panic!("must not retry per packet")).is_none());
        let fresh = OnceLock::new();
        let worker = initialize_worker(&fresh, || CryptoWorker::new(2)).unwrap();
        let batch = || (0..16).map(|value| value * 2).collect::<Vec<_>>();
        assert_eq!(try_run_on(worker, batch), Some(batch()));
    }

    #[test]
    fn full_in_flight_gate_falls_back_and_records_overload() {
        let worker = CryptoWorker::new(2).expect("create isolated crypto worker");
        worker.in_flight.store(2, Ordering::Release);

        assert_eq!(try_run_on(&worker, || 7usize), None);
        assert_eq!(worker.metrics.overloaded_jobs.load(Ordering::Relaxed), 1);

        worker.in_flight.store(0, Ordering::Release);
        assert_eq!(try_run_on(&worker, || 9usize), Some(9));
        assert_eq!(worker.in_flight.load(Ordering::Acquire), 0);
    }

    #[test]
    fn single_worker_leaves_batches_on_the_caller() {
        let worker = CryptoWorker::new(1).unwrap();
        assert_eq!(
            try_run_on(&worker, || panic!("unnecessary handoff")),
            None::<()>
        );
        assert_eq!(worker.metrics.overloaded_jobs.load(Ordering::Relaxed), 0);
    }
}
