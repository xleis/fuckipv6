//! Bounded admission control for incoming peer handshakes.
//!
//! The guard reserves capacity before expensive responder state is allocated.
//! Reservations are released explicitly when a handshake completes and by
//! `Drop` on every rejection/cancellation path. Expired reservations are
//! reclaimed lazily on admission or metrics reads; active reservations are
//! never evicted to make room for a new peer.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use thiserror::Error;

/// Stable admission key for one authenticated (or claimed) peer identity.
pub(crate) type AdmissionIdentity = [u8; 32];

/// Limits applied to one shared handshake admission table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HandshakeAdmissionConfig {
    /// Maximum active reservations from one source IP.
    pub per_source: usize,
    /// Maximum active reservations for one peer identity.
    pub per_identity: usize,
    /// Maximum active reservations across all sources and identities.
    pub global: usize,
    /// Maximum rows retained in the bounded reservation table.
    pub max_entries: usize,
    /// Lifetime of a reservation while key confirmation is pending.
    pub ttl: Duration,
}

impl Default for HandshakeAdmissionConfig {
    fn default() -> Self {
        Self {
            per_source: 8,
            per_identity: 2,
            global: 128,
            max_entries: 256,
            ttl: Duration::from_secs(10),
        }
    }
}

impl HandshakeAdmissionConfig {
    fn validate(self) -> Result<Self, HandshakeAdmissionError> {
        if self.per_source == 0 {
            return Err(HandshakeAdmissionError::InvalidConfig(
                "per-source limit must be greater than zero",
            ));
        }
        if self.per_identity == 0 {
            return Err(HandshakeAdmissionError::InvalidConfig(
                "per-identity limit must be greater than zero",
            ));
        }
        if self.global == 0 {
            return Err(HandshakeAdmissionError::InvalidConfig(
                "global limit must be greater than zero",
            ));
        }
        if self.max_entries == 0 {
            return Err(HandshakeAdmissionError::InvalidConfig(
                "table limit must be greater than zero",
            ));
        }
        if self.ttl.is_zero() {
            return Err(HandshakeAdmissionError::InvalidConfig(
                "reservation TTL must be greater than zero",
            ));
        }
        Ok(self)
    }
}

/// Limits for expensive HELLO signature verification and responder KEM work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HelloValidationConfig {
    /// Maximum responder handshakes that may execute cryptographic validation
    /// concurrently across all peer states sharing this guard.
    pub max_in_flight: usize,
    /// Whether a source already present in the peer's registered/authenticated
    /// endpoint set may skip the stateless Cookie challenge while budget is
    /// available. Unknown sources always require a Cookie.
    pub allow_direct: bool,
}

impl Default for HelloValidationConfig {
    fn default() -> Self {
        Self {
            max_in_flight: 16,
            allow_direct: true,
        }
    }
}

impl HelloValidationConfig {
    fn validate(self) -> Result<Self, HandshakeAdmissionError> {
        if self.max_in_flight == 0 {
            return Err(HandshakeAdmissionError::InvalidConfig(
                "HELLO validation budget must be greater than zero",
            ));
        }
        Ok(self)
    }
}

/// Fail-closed reason an incoming handshake was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub(crate) enum HandshakeAdmissionError {
    #[error("handshake admission state is unavailable")]
    Unavailable,
    #[error("global concurrent-handshake limit reached")]
    GlobalLimit,
    #[error("per-source concurrent-handshake limit reached")]
    SourceLimit,
    #[error("per-identity concurrent-handshake limit reached")]
    IdentityLimit,
    #[error("handshake reservation table is full of active entries")]
    TableFull,
    #[error("handshake reservation has expired")]
    Expired,
    #[error("handshake reservation identity does not match")]
    IdentityMismatch,
    #[error("invalid handshake admission configuration: {0}")]
    InvalidConfig(&'static str),
}

/// Monotonic counters and a current gauge for handshake admission.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HandshakeAdmissionMetrics {
    pub active_reservations: u64,
    pub source_entries: u64,
    pub identity_entries: u64,
    pub admitted: u64,
    pub dropped: u64,
    pub expired: u64,
    pub rejected_global: u64,
    pub rejected_source: u64,
    pub rejected_identity: u64,
    pub rejected_table_full: u64,
    pub rejected_unavailable: u64,
    pub hello_validation_active: u64,
    pub hello_validation_capacity: u64,
    pub hello_validation_busy: u64,
}

impl HandshakeAdmissionMetrics {
    /// Total rejected handshakes across all fail-closed admission reasons.
    pub fn rejected_total(self) -> u64 {
        self.rejected_global
            .saturating_add(self.rejected_source)
            .saturating_add(self.rejected_identity)
            .saturating_add(self.rejected_table_full)
            .saturating_add(self.rejected_unavailable)
    }
}

#[derive(Default)]
struct Counters {
    admitted: AtomicU64,
    dropped: AtomicU64,
    expired: AtomicU64,
    rejected_global: AtomicU64,
    rejected_source: AtomicU64,
    rejected_identity: AtomicU64,
    rejected_table_full: AtomicU64,
    rejected_unavailable: AtomicU64,
}

struct HelloValidationBudget {
    config: HelloValidationConfig,
    active: AtomicUsize,
    busy: AtomicU64,
}

impl HelloValidationBudget {
    fn new(config: HelloValidationConfig) -> Self {
        Self {
            config,
            active: AtomicUsize::new(0),
            busy: AtomicU64::new(0),
        }
    }

    fn try_acquire(self: &Arc<Self>) -> Result<HelloValidationPermit, HelloValidationError> {
        let mut active = self.active.load(Ordering::Relaxed);
        loop {
            if active >= self.config.max_in_flight {
                self.busy.fetch_add(1, Ordering::Relaxed);
                return Err(HelloValidationError::Busy);
            }
            match self.active.compare_exchange_weak(
                active,
                active + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Ok(HelloValidationPermit {
                        budget: Arc::clone(self),
                    });
                }
                Err(current) => active = current,
            }
        }
    }
}

/// Stable fail-closed reason expensive HELLO validation could not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub(crate) enum HelloValidationError {
    #[error("HELLO validation capacity is busy")]
    Busy,
}

#[derive(Debug, Clone)]
struct Reservation {
    source: IpAddr,
    identity: Option<AdmissionIdentity>,
    expires_at: Instant,
}

#[derive(Default)]
struct AdmissionState {
    next_id: u64,
    reservations: HashMap<u64, Reservation>,
    expirations: BTreeMap<(Instant, u64), ()>,
    source_counts: HashMap<IpAddr, usize>,
    identity_counts: HashMap<AdmissionIdentity, usize>,
}

/// Shared, bounded handshake admission guard.
pub(crate) struct HandshakeAdmission {
    config: HandshakeAdmissionConfig,
    hello_validation: Arc<HelloValidationBudget>,
    state: Mutex<AdmissionState>,
    counters: Counters,
}

impl HandshakeAdmission {
    /// Build a guard from explicit limits. Invalid or zero limits fail closed.
    pub(crate) fn new(
        config: HandshakeAdmissionConfig,
    ) -> Result<Arc<Self>, HandshakeAdmissionError> {
        Self::new_with_hello_validation(config, HelloValidationConfig::default())
    }

    /// Build a guard with explicit handshake and HELLO-validation limits.
    pub(crate) fn new_with_hello_validation(
        config: HandshakeAdmissionConfig,
        hello_validation: HelloValidationConfig,
    ) -> Result<Arc<Self>, HandshakeAdmissionError> {
        let config = config.validate()?;
        let hello_validation = hello_validation.validate()?;
        Ok(Arc::new(Self {
            config,
            hello_validation: Arc::new(HelloValidationBudget::new(hello_validation)),
            state: Mutex::new(AdmissionState::default()),
            counters: Counters::default(),
        }))
    }

    /// Build the production guard with conservative default limits.
    pub(crate) fn shared_default() -> Arc<Self> {
        Self::new(HandshakeAdmissionConfig::default())
            .expect("the built-in handshake admission configuration is valid")
    }

    /// Acquire one global slot for expensive HELLO signature/KEM validation.
    ///
    /// The returned permit releases the slot synchronously on drop, covering
    /// every success, error, cancellation, and panic-unwind path.
    pub(crate) fn try_reserve_hello_validation(
        self: &Arc<Self>,
    ) -> Result<HelloValidationPermit, HelloValidationError> {
        self.hello_validation.try_acquire()
    }

    /// Whether trusted sources may bypass the stateless Cookie challenge while
    /// a validation slot is available.
    pub(crate) fn allows_direct_hello(&self) -> bool {
        self.hello_validation.config.allow_direct
    }

    /// Reserve one handshake slot before allocating responder crypto state.
    pub(crate) fn try_reserve(
        self: &Arc<Self>,
        source: IpAddr,
        identity: AdmissionIdentity,
        now: Instant,
    ) -> Result<HandshakeAdmissionPermit, HandshakeAdmissionError> {
        self.try_reserve_optional_identity(source, Some(identity), now, true)
    }

    /// Try a direct-path reservation without counting pressure as a terminal
    /// admission rejection. The caller falls back to a stateless Cookie.
    pub(crate) fn try_reserve_quiet(
        self: &Arc<Self>,
        source: IpAddr,
        identity: AdmissionIdentity,
        now: Instant,
    ) -> Result<HandshakeAdmissionPermit, HandshakeAdmissionError> {
        self.try_reserve_optional_identity(source, Some(identity), now, false)
    }

    /// Reserve a pre-authentication QUIC handshake by source only.
    pub(crate) fn try_reserve_source(
        self: &Arc<Self>,
        source: IpAddr,
        now: Instant,
    ) -> Result<HandshakeAdmissionPermit, HandshakeAdmissionError> {
        self.try_reserve_optional_identity(source, None, now, true)
    }

    fn try_reserve_optional_identity(
        self: &Arc<Self>,
        source: IpAddr,
        identity: Option<AdmissionIdentity>,
        now: Instant,
        record_rejection: bool,
    ) -> Result<HandshakeAdmissionPermit, HandshakeAdmissionError> {
        let source = canonical_ip(source);
        let expires_at = now
            .checked_add(self.config.ttl)
            .ok_or(HandshakeAdmissionError::Unavailable)?;
        let mut state = self.lock_state()?;
        self.prune_expired_locked(&mut state, now);

        if state.reservations.len() >= self.config.global {
            if record_rejection {
                self.counters
                    .rejected_global
                    .fetch_add(1, Ordering::Relaxed);
            }
            return Err(HandshakeAdmissionError::GlobalLimit);
        }
        if state
            .source_counts
            .get(&source)
            .copied()
            .unwrap_or_default()
            >= self.config.per_source
        {
            if record_rejection {
                self.counters
                    .rejected_source
                    .fetch_add(1, Ordering::Relaxed);
            }
            return Err(HandshakeAdmissionError::SourceLimit);
        }
        if let Some(identity) = identity {
            if state
                .identity_counts
                .get(&identity)
                .copied()
                .unwrap_or_default()
                >= self.config.per_identity
            {
                if record_rejection {
                    self.counters
                        .rejected_identity
                        .fetch_add(1, Ordering::Relaxed);
                }
                return Err(HandshakeAdmissionError::IdentityLimit);
            }
        }
        if state.reservations.len() >= self.config.max_entries {
            if record_rejection {
                self.counters
                    .rejected_table_full
                    .fetch_add(1, Ordering::Relaxed);
            }
            return Err(HandshakeAdmissionError::TableFull);
        }

        let id = self.allocate_id_locked(&mut state)?;
        let reservation = Reservation {
            source,
            identity,
            expires_at,
        };
        state.reservations.insert(id, reservation);
        state.expirations.insert((expires_at, id), ());
        *state.source_counts.entry(source).or_default() += 1;
        if let Some(identity) = identity {
            *state.identity_counts.entry(identity).or_default() += 1;
        }
        self.counters.admitted.fetch_add(1, Ordering::Relaxed);

        Ok(HandshakeAdmissionPermit {
            admission: Arc::clone(self),
            id,
            expires_at,
        })
    }

    /// Snapshot counters after reclaiming reservations whose TTL elapsed.
    pub fn metrics(&self, now: Instant) -> HandshakeAdmissionMetrics {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(_) => {
                self.counters
                    .rejected_unavailable
                    .fetch_add(1, Ordering::Relaxed);
                return HandshakeAdmissionMetrics {
                    rejected_unavailable: self
                        .counters
                        .rejected_unavailable
                        .load(Ordering::Relaxed),
                    hello_validation_active: self.hello_validation.active.load(Ordering::Relaxed)
                        as u64,
                    hello_validation_capacity: self.hello_validation.config.max_in_flight as u64,
                    hello_validation_busy: self.hello_validation.busy.load(Ordering::Relaxed),
                    ..HandshakeAdmissionMetrics::default()
                };
            }
        };
        self.prune_expired_locked(&mut state, now);
        HandshakeAdmissionMetrics {
            active_reservations: state.reservations.len() as u64,
            source_entries: state.source_counts.len() as u64,
            identity_entries: state.identity_counts.len() as u64,
            admitted: self.counters.admitted.load(Ordering::Relaxed),
            dropped: self.counters.dropped.load(Ordering::Relaxed),
            expired: self.counters.expired.load(Ordering::Relaxed),
            rejected_global: self.counters.rejected_global.load(Ordering::Relaxed),
            rejected_source: self.counters.rejected_source.load(Ordering::Relaxed),
            rejected_identity: self.counters.rejected_identity.load(Ordering::Relaxed),
            rejected_table_full: self.counters.rejected_table_full.load(Ordering::Relaxed),
            rejected_unavailable: self.counters.rejected_unavailable.load(Ordering::Relaxed),
            hello_validation_active: self.hello_validation.active.load(Ordering::Relaxed) as u64,
            hello_validation_capacity: self.hello_validation.config.max_in_flight as u64,
            hello_validation_busy: self.hello_validation.busy.load(Ordering::Relaxed),
        }
    }

    fn lock_state(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, AdmissionState>, HandshakeAdmissionError> {
        self.state.lock().map_err(|_| {
            self.counters
                .rejected_unavailable
                .fetch_add(1, Ordering::Relaxed);
            HandshakeAdmissionError::Unavailable
        })
    }

    fn allocate_id_locked(
        &self,
        state: &mut AdmissionState,
    ) -> Result<u64, HandshakeAdmissionError> {
        let start = state.next_id;
        loop {
            let id = state.next_id;
            state.next_id = state.next_id.wrapping_add(1);
            if !state.reservations.contains_key(&id) {
                return Ok(id);
            }
            if state.next_id == start {
                self.counters
                    .rejected_table_full
                    .fetch_add(1, Ordering::Relaxed);
                return Err(HandshakeAdmissionError::TableFull);
            }
        }
    }

    fn prune_expired_locked(&self, state: &mut AdmissionState, now: Instant) {
        while let Some((&(expires_at, id), _)) = state.expirations.first_key_value() {
            if expires_at > now {
                break;
            }
            state.expirations.remove(&(expires_at, id));
            if let Some(reservation) = state.reservations.get(&id) {
                if reservation.expires_at == expires_at {
                    let reservation = state
                        .reservations
                        .remove(&id)
                        .expect("reservation checked above");
                    decrement_source(&mut state.source_counts, reservation.source);
                    if let Some(identity) = reservation.identity {
                        decrement_identity(&mut state.identity_counts, identity);
                    }
                    self.counters.expired.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    fn release(&self, id: u64, expires_at: Instant) {
        let Ok(mut state) = self.state.lock() else {
            self.counters
                .rejected_unavailable
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        state.expirations.remove(&(expires_at, id));
        if let Some(reservation) = state.reservations.remove(&id) {
            decrement_source(&mut state.source_counts, reservation.source);
            if let Some(identity) = reservation.identity {
                decrement_identity(&mut state.identity_counts, identity);
            }
            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ip)),
        IpAddr::V4(_) => ip,
    }
}

fn decrement_source(counts: &mut HashMap<IpAddr, usize>, source: IpAddr) {
    if let Some(count) = counts.get_mut(&source) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            counts.remove(&source);
        }
    }
}

fn decrement_identity(counts: &mut HashMap<AdmissionIdentity, usize>, identity: AdmissionIdentity) {
    if let Some(count) = counts.get_mut(&identity) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            counts.remove(&identity);
        }
    }
}

/// One global slot reserved for expensive responder validation.
pub(crate) struct HelloValidationPermit {
    budget: Arc<HelloValidationBudget>,
}

impl Drop for HelloValidationPermit {
    fn drop(&mut self) {
        let previous = self.budget.active.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous > 0, "HELLO validation budget underflow");
    }
}

/// One active admission reservation. Dropping it releases capacity.
pub(crate) struct HandshakeAdmissionPermit {
    admission: Arc<HandshakeAdmission>,
    id: u64,
    expires_at: Instant,
}

impl HandshakeAdmissionPermit {
    /// Whether this reservation still owns a live row in the bounded table.
    pub(crate) fn is_active(&self, now: Instant) -> bool {
        let Ok(mut state) = self.admission.state.lock() else {
            self.admission
                .counters
                .rejected_unavailable
                .fetch_add(1, Ordering::Relaxed);
            return false;
        };
        self.admission.prune_expired_locked(&mut state, now);
        state
            .reservations
            .get(&self.id)
            .is_some_and(|reservation| reservation.expires_at > now)
    }

    /// Attach an authenticated identity after a pre-authentication TLS flight.
    pub(crate) fn bind_identity(
        &mut self,
        identity: AdmissionIdentity,
        now: Instant,
    ) -> Result<(), HandshakeAdmissionError> {
        let mut state = self.admission.lock_state()?;
        self.admission.prune_expired_locked(&mut state, now);
        let Some(existing_identity) = state
            .reservations
            .get(&self.id)
            .map(|reservation| reservation.identity)
        else {
            return Err(HandshakeAdmissionError::Expired);
        };
        if let Some(existing_identity) = existing_identity {
            return if existing_identity == identity {
                Ok(())
            } else {
                Err(HandshakeAdmissionError::IdentityMismatch)
            };
        }
        if state
            .identity_counts
            .get(&identity)
            .copied()
            .unwrap_or_default()
            >= self.admission.config.per_identity
        {
            self.admission
                .counters
                .rejected_identity
                .fetch_add(1, Ordering::Relaxed);
            return Err(HandshakeAdmissionError::IdentityLimit);
        }

        state
            .reservations
            .get_mut(&self.id)
            .expect("reservation checked above")
            .identity = Some(identity);
        *state.identity_counts.entry(identity).or_default() += 1;
        Ok(())
    }
}

impl Drop for HandshakeAdmissionPermit {
    fn drop(&mut self) {
        self.admission.release(self.id, self.expires_at);
    }
}
