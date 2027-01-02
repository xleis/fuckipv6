//! Shared-UDP integration state for the Secure Session v2 classic profile.
//!
//! The dedicated-socket adapter in [`super::secure_session`] validates the wire
//! protocol. This module provides the smaller state machine used by
//! [`super::connection::P2pEngine`], where one UDP receiver must multiplex
//! handshake, encrypted data and legacy control traffic.
//!
//! Role selection is deterministic: the lexicographically smaller long-term
//! Ed25519 public key is the initiator. This avoids simultaneous-open glare and
//! lets both endpoints derive the same pair-scoped receiver indices without
//! trusting an unauthenticated negotiated role field.

use bytes::{Bytes, BytesMut};
use ed25519_dalek::VerifyingKey;
use fuckipv6_common::PeerInfo;
use fuckipv6_secure_session::cookie::{CookieBinding, CookieError, CookieKey};
use fuckipv6_secure_session::driver::{
    DriverError, InitiatorHandshake, ResponderHandshake, SessionDriver, SessionInstallConfig,
};
use fuckipv6_secure_session::handshake::{
    ClassicResponder, Ed25519Identity, HandshakeError, Hello,
};
use fuckipv6_secure_session::wire::{
    classic_endpoint_context, AcceptFrame, ClassicEndpointContextInput, ConfirmFrame,
    ControlCodecError, ControlMessage, CookieChallengeFrame, HelloWithCookieFrame,
};
use fuckipv6_secure_session::{
    DataHeader, SessionError, AEAD_TAG_LEN, DATA_HEADER_LEN, MAX_DATA_PACKET_LEN,
    MAX_EPOCH_LIFETIME, MAX_RETIRED_RECEIVE_EPOCHS, PROTOCOL_VERSION, RETIRED_EPOCH_GRACE,
};
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::AtomicBool;
#[cfg(feature = "secure-lock-metrics")]
use std::sync::atomic::AtomicU64;
#[cfg(feature = "secure-lock-metrics")]
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::{Mutex, MutexGuard, RwLock};

use super::admission::{
    HandshakeAdmission, HandshakeAdmissionError, HandshakeAdmissionPermit, HelloValidationError,
};
use super::secure_session::SessionPolicy;

/// Network-separation domain bound into the v2 endpoint context.
const P2P_NETWORK_CONTEXT: &[u8] = b"fuckipv6-p2p-v2";
/// Replace an initiator HELLO this long before the responder freshness window
/// rejects its timestamp. The retry task sends the same HELLO until this age.
const HELLO_REFRESH_AFTER: Duration = Duration::from_secs(30);
/// Start a replacement handshake this long before the active epoch expires.
const REKEY_LEAD_TIME: Duration = Duration::from_secs(30);
/// A completed initiator handshake waits for authenticated new-epoch traffic
/// from the responder before its new send keys become active.
const STAGED_GENERATION_TIMEOUT: Duration = Duration::from_secs(30);

/// Thread-local diagnostics for the narrow receive-epoch retirement race.
///
/// These counters exist only in test/debug builds: they are deliberately not
/// part of the runtime metrics or release dataplane. Keeping them thread-local
/// also avoids adding synchronization to the packet receive path.
#[cfg(debug_assertions)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct EpochRaceDiagnostics {
    active_generation_installs: u64,
    retired_epochs_pruned: u64,
    retired_epochs_evicted: u64,
    retired_epoch_open_attempts: u64,
    missing_retired_epoch_slots: u64,
    last_missing_epoch: Option<u16>,
    last_active_epoch: Option<u16>,
    retired_slots_at_last_miss: usize,
}

#[cfg(debug_assertions)]
thread_local! {
    static EPOCH_RACE_DIAGNOSTICS: std::cell::Cell<EpochRaceDiagnostics> =
        const { std::cell::Cell::new(EpochRaceDiagnostics {
            active_generation_installs: 0,
            retired_epochs_pruned: 0,
            retired_epochs_evicted: 0,
            retired_epoch_open_attempts: 0,
            missing_retired_epoch_slots: 0,
            last_missing_epoch: None,
            last_active_epoch: None,
            retired_slots_at_last_miss: 0,
        }) };
}

#[cfg(debug_assertions)]
fn update_epoch_race_diagnostics(update: impl FnOnce(&mut EpochRaceDiagnostics)) {
    EPOCH_RACE_DIAGNOSTICS.with(|diagnostics| {
        let mut current = diagnostics.get();
        update(&mut current);
        diagnostics.set(current);
    });
}

/// One frame that must be sent on the shared UDP socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SecureControlAction {
    pub destination: SocketAddr,
    pub frame: Vec<u8>,
    pub kind: &'static str,
}

/// Errors produced while driving a peer through handshake and data states.
#[derive(Debug, Error)]
pub(crate) enum SecureRuntimeError {
    #[error("peer public key is not a valid Ed25519 verification key")]
    InvalidPeerPublicKey,
    #[error("Secure Session v2 handshake setup failed: {0}")]
    Handshake(#[from] HandshakeError),
    #[error("Secure Session v2 handshake codec failed: {0}")]
    ControlCodec(#[from] ControlCodecError),
    #[error("Secure Session v2 cookie failed: {0}")]
    Cookie(#[from] CookieError),
    #[error("Secure Session v2 driver failed: {0}")]
    Driver(#[from] DriverError),
    #[error("handshake admission rejected: {0}")]
    Admission(#[from] HandshakeAdmissionError),
    #[error("HELLO validation rejected: {0}")]
    HelloValidation(#[from] HelloValidationError),
    #[error("Secure Session v2 is not established for this peer")]
    NotEstablished,
    #[error("Secure Session v2 has been revoked for this peer")]
    Revoked,
    #[error("Secure Session v2 handshake has no compatible initiator/responder role")]
    InvalidRole,
    #[error("peer has no registered UDP endpoint")]
    EmptyEndpointSet,
    #[error("Secure Session v2 control frame arrived from untrusted peer endpoint {actual}")]
    UntrustedControlSource { actual: SocketAddr },
    #[error("expected a Secure Session v2 {expected} frame")]
    UnexpectedFrame { expected: &'static str },
    #[error("plaintext is too large for one Secure Session v2 UDP packet: {len} bytes")]
    PayloadTooLarge { len: usize },
    #[error(
        "Secure Session v2 packet buffer is too small: need {required} bytes, have {actual} bytes"
    )]
    PacketBufferTooSmall { required: usize, actual: usize },
    #[error("system clock is before the Unix epoch")]
    InvalidSystemClock,
    #[error("Secure Session v2 epoch space is exhausted")]
    EpochExhausted,
    #[error("Secure Session v2 rekey attempted to reuse or roll back an epoch")]
    EpochRollback,
    #[error("Secure Session v2 rekey would downgrade a negotiated data suite")]
    SuiteDowngrade,
}

struct PendingInitiator {
    handshake: InitiatorHandshake,
    hello: Hello,
    issued_at: u64,
    epoch: u16,
    expires_at: Instant,
    hello_frame: Vec<u8>,
}

struct PendingResponder {
    handshake: ResponderHandshake,
    hello: Hello,
    epoch: u16,
    accept_frame: Vec<u8>,
    admission: HandshakeAdmissionPermit,
    expires_at: Instant,
}

struct InitiatorConfirmation {
    accept_frame: AcceptFrame,
    confirm_frame: Vec<u8>,
    destination: SocketAddr,
    expires_at: Instant,
}

struct StagedInitiator {
    driver: SessionDriver,
    confirmation: InitiatorConfirmation,
}

struct RetiredGeneration {
    driver: SessionDriver,
    epoch: u16,
    discard_at: Instant,
}

/// Per-peer secure-state lock acquisition and hold-time counters.
///
/// The counters intentionally describe the current mutex boundary rather than
/// claiming that the state has already been split. A snapshot makes contention
/// and the cost of moving batch AEAD under the lock measurable before changing
/// concurrency semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecureLockOperation {
    Outbound,
    Inbound,
    Control,
    Lifecycle,
    Diagnostics,
}

impl SecureLockOperation {
    const COUNT: usize = 5;

    #[cfg(feature = "secure-lock-metrics")]
    const fn index(self) -> usize {
        match self {
            Self::Outbound => 0,
            Self::Inbound => 1,
            Self::Control => 2,
            Self::Lifecycle => 3,
            Self::Diagnostics => 4,
        }
    }
}

/// Lock acquisition and hold-time counters for one secure-state operation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SecureLockOperationMetrics {
    pub acquisitions: u64,
    pub contended_acquisitions: u64,
    pub wait_ns_total: u64,
    pub wait_ns_max: u64,
    pub hold_ns_total: u64,
    pub hold_ns_max: u64,
}

impl SecureLockOperationMetrics {
    fn merge(&mut self, other: Self) {
        self.acquisitions = self.acquisitions.saturating_add(other.acquisitions);
        self.contended_acquisitions = self
            .contended_acquisitions
            .saturating_add(other.contended_acquisitions);
        self.wait_ns_total = self.wait_ns_total.saturating_add(other.wait_ns_total);
        self.wait_ns_max = self.wait_ns_max.max(other.wait_ns_max);
        self.hold_ns_total = self.hold_ns_total.saturating_add(other.hold_ns_total);
        self.hold_ns_max = self.hold_ns_max.max(other.hold_ns_max);
    }
}

/// Per-peer secure-state lock counters, including an operation breakdown.
///
/// The aggregate fields describe the current mutex boundary. The operation
/// array separates outbound sealing, inbound opening, control/rekey, lifecycle
/// admission, and diagnostics so contention can be attributed before changing
/// the locking model. Array order is outbound, inbound, control, lifecycle,
/// diagnostics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SecureLockMetrics {
    pub acquisitions: u64,
    pub contended_acquisitions: u64,
    pub wait_ns_total: u64,
    pub wait_ns_max: u64,
    pub hold_ns_total: u64,
    pub hold_ns_max: u64,
    pub operations: [SecureLockOperationMetrics; SecureLockOperation::COUNT],
}

impl SecureLockMetrics {
    pub(crate) fn merge(&mut self, other: Self) {
        self.acquisitions = self.acquisitions.saturating_add(other.acquisitions);
        self.contended_acquisitions = self
            .contended_acquisitions
            .saturating_add(other.contended_acquisitions);
        self.wait_ns_total = self.wait_ns_total.saturating_add(other.wait_ns_total);
        self.wait_ns_max = self.wait_ns_max.max(other.wait_ns_max);
        self.hold_ns_total = self.hold_ns_total.saturating_add(other.hold_ns_total);
        self.hold_ns_max = self.hold_ns_max.max(other.hold_ns_max);
        for (operation, other_operation) in self.operations.iter_mut().zip(other.operations) {
            operation.merge(other_operation);
        }
    }

    pub(crate) fn average_wait_ns(self) -> u64 {
        self.wait_ns_total
            .checked_div(self.acquisitions)
            .unwrap_or_default()
    }

    pub(crate) fn average_hold_ns(self) -> u64 {
        self.hold_ns_total
            .checked_div(self.acquisitions)
            .unwrap_or_default()
    }
}

#[cfg(feature = "secure-lock-metrics")]
#[derive(Default)]
struct SecureLockOperationCounters {
    acquisitions: AtomicU64,
    contended_acquisitions: AtomicU64,
    wait_ns_total: AtomicU64,
    wait_ns_max: AtomicU64,
    hold_ns_total: AtomicU64,
    hold_ns_max: AtomicU64,
}

#[cfg(feature = "secure-lock-metrics")]
impl SecureLockOperationCounters {
    fn snapshot(&self) -> SecureLockOperationMetrics {
        SecureLockOperationMetrics {
            acquisitions: self.acquisitions.load(Ordering::Relaxed),
            contended_acquisitions: self.contended_acquisitions.load(Ordering::Relaxed),
            wait_ns_total: self.wait_ns_total.load(Ordering::Relaxed),
            wait_ns_max: self.wait_ns_max.load(Ordering::Relaxed),
            hold_ns_total: self.hold_ns_total.load(Ordering::Relaxed),
            hold_ns_max: self.hold_ns_max.load(Ordering::Relaxed),
        }
    }
}

#[cfg(feature = "secure-lock-metrics")]
#[derive(Default)]
struct SecureLockCounters {
    total: SecureLockOperationCounters,
    by_operation: [SecureLockOperationCounters; SecureLockOperation::COUNT],
}

#[cfg(feature = "secure-lock-metrics")]
impl SecureLockCounters {
    fn operation(&self, operation: SecureLockOperation) -> &SecureLockOperationCounters {
        &self.by_operation[operation.index()]
    }

    fn snapshot(&self) -> SecureLockMetrics {
        let total = self.total.snapshot();
        let operations = std::array::from_fn(|index| self.by_operation[index].snapshot());
        SecureLockMetrics {
            acquisitions: total.acquisitions,
            contended_acquisitions: total.contended_acquisitions,
            wait_ns_total: total.wait_ns_total,
            wait_ns_max: total.wait_ns_max,
            hold_ns_total: total.hold_ns_total,
            hold_ns_max: total.hold_ns_max,
            operations,
        }
    }
}

struct SecureLockGuard<'a> {
    guard: Option<MutexGuard<'a, SecureState>>,
    #[cfg(feature = "secure-lock-metrics")]
    total: &'a SecureLockOperationCounters,
    #[cfg(feature = "secure-lock-metrics")]
    operation: &'a SecureLockOperationCounters,
    #[cfg(feature = "secure-lock-metrics")]
    acquired_at: Instant,
}

impl Deref for SecureLockGuard<'_> {
    type Target = SecureState;

    fn deref(&self) -> &Self::Target {
        self.guard
            .as_deref()
            .expect("secure lock guard is present until drop")
    }
}

impl DerefMut for SecureLockGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard
            .as_deref_mut()
            .expect("secure lock guard is present until drop")
    }
}

impl Drop for SecureLockGuard<'_> {
    fn drop(&mut self) {
        #[cfg(feature = "secure-lock-metrics")]
        {
            let held = duration_ns(self.acquired_at.elapsed());
            for counters in [self.total, self.operation] {
                add_atomic(&counters.hold_ns_total, held);
                update_atomic_max(&counters.hold_ns_max, held);
            }
        }
        drop(self.guard.take());
    }
}

#[cfg(feature = "secure-lock-metrics")]
fn duration_ns(duration: Duration) -> u64 {
    duration.as_nanos().min(u128::from(u64::MAX)) as u64
}

#[cfg(feature = "secure-lock-metrics")]
fn add_atomic(target: &AtomicU64, value: u64) {
    target.fetch_add(value, Ordering::Relaxed);
}

#[cfg(feature = "secure-lock-metrics")]
fn update_atomic_max(target: &AtomicU64, value: u64) {
    let mut current = target.load(Ordering::Relaxed);
    while value > current {
        match target.compare_exchange_weak(current, value, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(observed) => current = observed,
        }
    }
}

#[derive(Default)]
struct SecureState {
    revoked: bool,
    driver: Option<SessionDriver>,
    active_generation_confirmed: bool,
    active_since: Option<Instant>,
    active_confirm: Option<ConfirmFrame>,
    initial_confirm: Option<InitiatorConfirmation>,
    staged_initiator: Option<StagedInitiator>,
    retired: VecDeque<RetiredGeneration>,
    authenticated_peer: Option<SocketAddr>,
    responder: Option<ClassicResponder>,
    pending_initiator: Option<PendingInitiator>,
    pending_responder: Option<PendingResponder>,
    /// Minimum epoch learned from a cryptographically authenticated responder
    /// `ACCEPT` after an epoch mismatch (e.g. one side restarted or reset).
    epoch_floor: Option<u16>,
}

pub(crate) struct SecurePeerState {
    local_identity: Ed25519Identity,
    expected_peer: VerifyingKey,
    endpoint_context: [u8; 32],
    policy: SessionPolicy,
    install_config: SessionInstallConfig,
    handshake_admission: Arc<HandshakeAdmission>,
    cookie_key: Arc<CookieKey>,
    trusted_endpoints: Vec<SocketAddr>,
    initiator: bool,
    local_receiver_index: u32,
    lifecycle_gate: Arc<RwLock<()>>,
    revoked: AtomicBool,
    state: Mutex<SecureState>,
    #[cfg(feature = "secure-lock-metrics")]
    state_lock_counters: SecureLockCounters,
}

impl SecurePeerState {
    /// Build per-peer state after checking that the local and remote identities
    /// are distinct and that the registered endpoint set is non-empty.
    pub(crate) fn new(
        local_identity: Ed25519Identity,
        local_virtual_ip: IpAddr,
        peer: &PeerInfo,
        handshake_admission: Arc<HandshakeAdmission>,
        cookie_key: Arc<CookieKey>,
    ) -> Result<Arc<Self>, SecureRuntimeError> {
        let peer_public: [u8; 32] = peer
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| SecureRuntimeError::InvalidPeerPublicKey)?;
        let expected_peer = VerifyingKey::from_bytes(&peer_public)
            .map_err(|_| SecureRuntimeError::InvalidPeerPublicKey)?;
        if local_identity.identity_id()
            == fuckipv6_secure_session::handshake::identity_id(&expected_peer)
        {
            return Err(SecureRuntimeError::Handshake(
                HandshakeError::DuplicateIdentity,
            ));
        }

        // The shared P2P runtime currently tracks one primary virtual address
        // per peer (`P2pEngine::local_ip`). Bind the same canonical address on
        // both sides instead of hashing the remote's full dual-stack metadata
        // while hashing only our local primary address. Dual-stack and
        // IPv6-only peers keep `virtual_ip` (IPv6); IPv4-only peers fall back
        // to their assigned IPv4 so both sides match `configure_local_ips`.
        let peer_primary_ip = if !peer.virtual_ip.is_unspecified() {
            IpAddr::V6(peer.virtual_ip)
        } else {
            peer.virtual_ips
                .ipv6
                .map(IpAddr::V6)
                .or_else(|| peer.virtual_ips.ipv4.map(IpAddr::V4))
                .unwrap_or(IpAddr::V6(peer.virtual_ip))
        };
        let peer_virtual_ips = [peer_primary_ip];
        let local_virtual_ips = [local_virtual_ip];

        let initiator = local_identity.verifying_key().as_bytes() < expected_peer.as_bytes();
        let (initiator_public, responder_public) = if initiator {
            (local_identity.verifying_key(), expected_peer)
        } else {
            (expected_peer, local_identity.verifying_key())
        };
        let (initiator_index, responder_index) =
            derive_receiver_indices(initiator_public.as_bytes(), responder_public.as_bytes());
        let install_config = if initiator {
            SessionInstallConfig {
                local_receiver_index: initiator_index,
                peer_receiver_index: responder_index,
            }
        } else {
            SessionInstallConfig {
                local_receiver_index: responder_index,
                peer_receiver_index: initiator_index,
            }
        };

        let (initiator_virtual_ips, responder_virtual_ips) = if initiator {
            (local_virtual_ips.as_slice(), peer_virtual_ips.as_slice())
        } else {
            (peer_virtual_ips.as_slice(), local_virtual_ips.as_slice())
        };
        let endpoint_context = classic_endpoint_context(&ClassicEndpointContextInput {
            network_id: P2P_NETWORK_CONTEXT,
            initiator_public_key: initiator_public.as_bytes(),
            responder_public_key: responder_public.as_bytes(),
            initiator_virtual_ips,
            responder_virtual_ips,
            initiator_endpoints: &[],
            responder_endpoints: &[],
        })?;

        let registered_endpoints = canonical_endpoints(&peer.endpoints);
        if registered_endpoints.is_empty() {
            return Err(SecureRuntimeError::EmptyEndpointSet);
        }
        let responder = if initiator {
            None
        } else {
            Some(ClassicResponder::new(
                local_identity.clone(),
                expected_peer,
            )?)
        };

        tracing::info!(
            local_identity = %hex_prefix(local_identity.verifying_key().as_bytes()),
            peer_identity = %hex_prefix(expected_peer.as_bytes()),
            role = if initiator { "initiator" } else { "responder" },
            endpoints = ?registered_endpoints,
            "Secure Session v2 对等状态已初始化"
        );

        Ok(Arc::new(Self {
            local_identity,
            expected_peer,
            endpoint_context,
            policy: SessionPolicy::default(),
            install_config,
            handshake_admission,
            cookie_key,
            trusted_endpoints: registered_endpoints.clone(),
            initiator,
            local_receiver_index: install_config.local_receiver_index,
            lifecycle_gate: Arc::new(RwLock::new(())),
            revoked: AtomicBool::new(false),
            #[cfg(feature = "secure-lock-metrics")]
            state_lock_counters: SecureLockCounters::default(),
            state: Mutex::new(SecureState {
                responder,
                ..SecureState::default()
            }),
        }))
    }

    /// Acquire the per-peer state lock.
    ///
    /// Instrumentation is a compile-time feature so the production fast path
    /// has no clock reads or counter atomics. Unit tests and profile builds
    /// enable it to attribute wait and hold time by operation.
    async fn lock_state(&self, operation: SecureLockOperation) -> SecureLockGuard<'_> {
        #[cfg(feature = "secure-lock-metrics")]
        {
            return self.lock_state_instrumented(operation).await;
        }
        #[cfg(not(feature = "secure-lock-metrics"))]
        {
            let _ = operation;
            SecureLockGuard {
                guard: Some(self.state.lock().await),
            }
        }
    }

    #[cfg(feature = "secure-lock-metrics")]
    async fn lock_state_instrumented(&self, operation: SecureLockOperation) -> SecureLockGuard<'_> {
        let started = Instant::now();
        let total = &self.state_lock_counters.total;
        let operation_counters = self.state_lock_counters.operation(operation);
        let guard = match self.state.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                for counters in [total, operation_counters] {
                    counters
                        .contended_acquisitions
                        .fetch_add(1, Ordering::Relaxed);
                }
                let guard = self.state.lock().await;
                let waited = duration_ns(started.elapsed());
                for counters in [total, operation_counters] {
                    add_atomic(&counters.wait_ns_total, waited);
                    update_atomic_max(&counters.wait_ns_max, waited);
                }
                guard
            }
        };
        for counters in [total, operation_counters] {
            counters.acquisitions.fetch_add(1, Ordering::Relaxed);
        }
        SecureLockGuard {
            guard: Some(guard),
            total,
            operation: operation_counters,
            acquired_at: Instant::now(),
        }
    }

    #[allow(
        dead_code,
        reason = "surfaced by the connection metrics in the next commit"
    )]
    pub(crate) fn lock_metrics(&self) -> SecureLockMetrics {
        #[cfg(feature = "secure-lock-metrics")]
        {
            self.state_lock_counters.snapshot()
        }
        #[cfg(not(feature = "secure-lock-metrics"))]
        {
            SecureLockMetrics::default()
        }
    }

    /// Whether this endpoint is the deterministic initiator.
    pub(crate) const fn is_initiator(&self) -> bool {
        self.initiator
    }

    /// Whether the active v2 generation is authenticated in both directions.
    pub(crate) async fn is_established(&self) -> bool {
        let state = self.lock_state(SecureLockOperation::Diagnostics).await;
        !state.revoked && state.driver.is_some() && state.active_generation_confirmed
    }

    /// Whether the session has authenticated a real UDP peer address (non-zero
    /// port) rather than a synthetic signaling-only port-zero placeholder.
    pub(crate) async fn has_direct_udp_endpoint(&self) -> bool {
        let state = self.lock_state(SecureLockOperation::Diagnostics).await;
        !state.revoked && state.authenticated_peer.is_some_and(|addr| addr.port() != 0)
    }

    /// Prevent new session work and wait for already admitted session work.
    ///
    /// Callers performing transport I/O must hold this permission until the
    /// sealed packet or handshake frame has been handed to the transport.
    /// Callers consuming authenticated inbound plaintext must hold it until the
    /// plaintext has been delivered or cached. This keeps revocation local to
    /// one peer instead of holding the global connection index across slow I/O.
    pub(crate) async fn acquire_session_permission(
        &self,
    ) -> Result<tokio::sync::RwLockReadGuard<'_, ()>, SecureRuntimeError> {
        let permission = self.lifecycle_gate.read().await;
        if self.revoked.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(SecureRuntimeError::Revoked);
        }
        Ok(permission)
    }

    pub(crate) async fn acquire_owned_session_permission(
        &self,
    ) -> Result<tokio::sync::OwnedRwLockReadGuard<()>, SecureRuntimeError> {
        let permission = self.lifecycle_gate.clone().read_owned().await;
        if self.revoked.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(SecureRuntimeError::Revoked);
        }
        Ok(permission)
    }

    /// Permanently revoke this per-peer session instance.
    ///
    /// The terminal flag and all reusable handshake/session material are changed
    /// under the same lock used by `seal`, `open` and `handle_control`. This waits
    /// for admitted session work to finish, so after it returns no in-flight or
    /// future operation on this instance can seal, open, resume a pending
    /// handshake, or install a new driver. Ciphertext already returned to a caller
    /// is outside this session object's control.
    pub(crate) async fn revoke(&self) -> bool {
        let _lifecycle = self.lifecycle_gate.write().await;
        let mut state = self.lock_state(SecureLockOperation::Lifecycle).await;
        if state.revoked {
            return false;
        }
        state.revoked = true;
        self.revoked
            .store(true, std::sync::atomic::Ordering::Relaxed);
        state.driver = None;
        state.active_generation_confirmed = false;
        state.active_since = None;
        state.active_confirm = None;
        state.initial_confirm = None;
        state.staged_initiator = None;
        state.retired.clear();
        state.authenticated_peer = None;
        state.responder = None;
        state.pending_initiator = None;
        state.pending_responder = None;
        true
    }

    /// Return a current or reusable initiator HELLO frame.
    ///
    /// Repeated calls return the exact same frame while it remains fresh so a
    /// responder's replay cache can recognize retransmissions. An abandoned
    /// attempt is replaced after [`HELLO_REFRESH_AFTER`].
    pub(crate) async fn initiate_frame(&self) -> Result<Option<Vec<u8>>, SecureRuntimeError> {
        let mut state = self.lock_state(SecureLockOperation::Control).await;
        let now = Instant::now();
        prune_state(&mut state, now);
        if state.revoked {
            return Err(SecureRuntimeError::Revoked);
        }
        if !self.initiator {
            return Ok(None);
        }
        let needs_rekey = match state.driver.as_ref() {
            Some(driver) => driver_rekey_due(driver, state.active_since, now),
            None => true,
        };
        if !needs_rekey || state.staged_initiator.is_some() {
            return Ok(None);
        }
        let now = unix_timestamp()?;
        let base_epoch = next_epoch(state.driver.as_ref())?;
        let epoch = state
            .epoch_floor
            .map_or(base_epoch, |floor| base_epoch.max(floor));
        if let Some(pending) = state.pending_initiator.as_ref() {
            if pending.epoch == epoch
                && now.saturating_sub(pending.issued_at) < HELLO_REFRESH_AFTER.as_secs()
            {
                return Ok(Some(pending.hello_frame.clone()));
            }
        }

        let (handshake, hello) = InitiatorHandshake::start(
            &self.local_identity,
            self.expected_peer,
            self.policy.preferred_suite().id(),
            self.endpoint_context,
            epoch,
            now,
            self.install_config,
            None,
        )?;
        let hello_frame = hello.encode_control();
        tracing::debug!(
            peer_identity = %hex_prefix(self.expected_peer.as_bytes()),
            issued_at = now,
            frame_len = hello_frame.len(),
            "已生成 Secure Session v2 HELLO"
        );
        state.pending_initiator = Some(PendingInitiator {
            handshake,
            hello,
            issued_at: now,
            epoch,
            expires_at: Instant::now() + STAGED_GENERATION_TIMEOUT,
            hello_frame: hello_frame.clone(),
        });
        Ok(Some(hello_frame))
    }

    /// Retransmit the CONFIRM for an initiator rekey until authenticated
    /// responder traffic proves that the responder installed the same epoch.
    pub(crate) async fn retry_staged_confirm(
        &self,
    ) -> Result<Option<SecureControlAction>, SecureRuntimeError> {
        let mut state = self.lock_state(SecureLockOperation::Control).await;
        prune_state(&mut state, Instant::now());
        if state.revoked {
            return Err(SecureRuntimeError::Revoked);
        }
        let confirmation = state
            .staged_initiator
            .as_ref()
            .map(|staged| &staged.confirmation)
            .or(state.initial_confirm.as_ref());
        Ok(confirmation
            .map(|confirmation| confirmation_action(confirmation, confirmation.destination)))
    }

    /// Process one authenticated or rejectable v2 control frame.
    pub(crate) async fn handle_control(
        &self,
        source: SocketAddr,
        message: ControlMessage,
    ) -> Result<Vec<SecureControlAction>, SecureRuntimeError> {
        self.handle_control_inner(source, message, false).await
    }

    /// Process a v2 control frame whose source IP was authenticated by the
    /// signaling relay rather than by a UDP packet source address.
    pub(crate) async fn handle_control_from_signaling(
        &self,
        source: SocketAddr,
        message: ControlMessage,
    ) -> Result<Vec<SecureControlAction>, SecureRuntimeError> {
        self.handle_control_inner(source, message, true).await
    }

    async fn handle_control_inner(
        &self,
        source: SocketAddr,
        message: ControlMessage,
        signaling_authenticated: bool,
    ) -> Result<Vec<SecureControlAction>, SecureRuntimeError> {
        let source = canonical_endpoint(source);
        tracing::debug!(
            %source,
            peer_identity = %hex_prefix(self.expected_peer.as_bytes()),
            role = if self.initiator { "initiator" } else { "responder" },
            frame = control_variant(&message),
            "收到 Secure Session v2 控制帧"
        );
        let mut state = self.lock_state(SecureLockOperation::Control).await;
        prune_state(&mut state, Instant::now());
        if state.revoked {
            return Err(SecureRuntimeError::Revoked);
        }
        match message {
            ControlMessage::Hello(hello) => {
                if !self.initiator {
                    if !self.handshake_admission.allows_direct_hello()
                        || !self.is_trusted_control_source(&state, source)
                    {
                        return self.challenge_hello(source, hello);
                    }
                    return self.accept_initial_hello(&mut state, source, hello);
                }
                Err(SecureRuntimeError::UnexpectedFrame {
                    expected: "COOKIE_CHALLENGE, ACCEPT or CONFIRM",
                })
            }
            ControlMessage::CookieChallenge(challenge) => {
                if self.initiator {
                    return self.accept_cookie_challenge(
                        &mut state,
                        source,
                        challenge,
                        signaling_authenticated,
                    );
                }
                Err(SecureRuntimeError::UnexpectedFrame {
                    expected: "HELLO or CONFIRM",
                })
            }
            ControlMessage::HelloWithCookie(retry) => {
                if !self.initiator {
                    let hello = retry.hello.clone();
                    return match self.accept_hello_with_cookie(&mut state, source, retry) {
                        Ok(actions) => Ok(actions),
                        Err(SecureRuntimeError::Cookie(error)) => {
                            tracing::debug!(
                                peer_identity = %hex_prefix(self.expected_peer.as_bytes()),
                                %source,
                                error = %error,
                                "Secure Session v2 重试 HELLO 的 cookie 无效，重新发送 COOKIE_CHALLENGE"
                            );
                            self.challenge_hello(source, hello)
                        }
                        Err(error) => Err(error),
                    };
                }
                Err(SecureRuntimeError::UnexpectedFrame {
                    expected: "COOKIE_CHALLENGE, ACCEPT or CONFIRM",
                })
            }
            ControlMessage::Accept(accept) => {
                if !self.initiator {
                    return Err(SecureRuntimeError::UnexpectedFrame {
                        expected: "HELLO or CONFIRM",
                    });
                }
                if let Some(confirmation) = state
                    .staged_initiator
                    .as_ref()
                    .map(|staged| &staged.confirmation)
                    .or(state.initial_confirm.as_ref())
                {
                    if confirmation.accept_frame == accept {
                        // An exact retransmission may arrive on the other transport.
                        // Reply there without rebinding the data endpoint.
                        return Ok(vec![confirmation_action(confirmation, source)]);
                    }
                }
                let Some(pending) = state.pending_initiator.as_ref() else {
                    return Err(SecureRuntimeError::UnexpectedFrame { expected: "HELLO" });
                };
                let now = Instant::now();
                if now >= pending.expires_at {
                    state.pending_initiator = None;
                    return Err(HandshakeAdmissionError::Expired.into());
                }
                if accept.accept.epoch != pending.epoch {
                    // Check whether the peer sent a cryptographically valid
                    // ACCEPT for this HELLO with a different epoch (e.g. one
                    // peer restarted or reconnected half-open). Self-heal by
                    // aligning the next HELLO epoch instead of deadlocking.
                    if let Ok(remote_epoch) = pending
                        .handshake
                        .verify_authenticated_accept_epoch(&accept.accept, pending.issued_at)
                    {
                        if remote_epoch > pending.epoch {
                            tracing::info!(
                                peer_identity = %hex_prefix(self.expected_peer.as_bytes()),
                                local_requested = pending.epoch,
                                remote_epoch,
                                "检测到对端 Secure Session v2 epoch 领先，自动对齐至对端 epoch 重试握手"
                            );
                            state.epoch_floor = Some(remote_epoch);
                            state.pending_initiator = None;
                        } else if remote_epoch == 1 && pending.epoch > 1 {
                            tracing::info!(
                                peer_identity = %hex_prefix(self.expected_peer.as_bytes()),
                                local_requested = pending.epoch,
                                "检测到对端 Secure Session v2 已重置回 epoch 1，重置本地会话以重新收敛"
                            );
                            state.driver = None;
                            state.active_generation_confirmed = false;
                            state.active_since = None;
                            state.initial_confirm = None;
                            state.staged_initiator = None;
                            state.epoch_floor = None;
                            state.pending_initiator = None;
                        }
                    }
                    return Err(HandshakeError::AcceptMismatch.into());
                }
                if let Some(active) = state.driver.as_ref() {
                    if active.epoch().is_some_and(|epoch| pending.epoch <= epoch) {
                        return Err(SecureRuntimeError::EpochRollback);
                    }
                    if active.suite().map(|suite| suite.id()) != Some(accept.accept.suite_id) {
                        return Err(SecureRuntimeError::SuiteDowngrade);
                    }
                }
                pending
                    .handshake
                    .validate_accept_wire(&accept, pending.issued_at)?;
                let pending = state
                    .pending_initiator
                    .take()
                    .expect("validated pending initiator");
                let (driver, confirm) =
                    pending
                        .handshake
                        .complete_wire(&accept, pending.issued_at, now)?;
                if driver.epoch() != Some(pending.epoch) {
                    return Err(SecureRuntimeError::EpochRollback);
                }
                state.epoch_floor = None;
                let confirmation = InitiatorConfirmation {
                    accept_frame: accept,
                    confirm_frame: confirm.encode(),
                    destination: source,
                    expires_at: now + STAGED_GENERATION_TIMEOUT,
                };
                let action = confirmation_action(&confirmation, source);
                if state.driver.is_some() {
                    state.staged_initiator = Some(StagedInitiator {
                        driver,
                        confirmation,
                    });
                } else {
                    install_active_generation(&mut state, driver, now)?;
                    state.initial_confirm = Some(confirmation);
                }
                record_control_endpoint(&mut state, source, signaling_authenticated);
                Ok(vec![action])
            }
            ControlMessage::Confirm(confirm) => {
                if self.initiator {
                    return Err(SecureRuntimeError::UnexpectedFrame { expected: "ACCEPT" });
                }
                if state.active_confirm.as_ref() == Some(&confirm) {
                    // A byte-exact retransmission of the CONFIRM that activated
                    // this generation is idempotent. Any other frame, even one
                    // carrying the public active session id, must be verified.
                    return Ok(Vec::new());
                }
                let Some(pending) = state.pending_responder.as_ref() else {
                    return Err(SecureRuntimeError::UnexpectedFrame { expected: "HELLO" });
                };
                let now = Instant::now();
                if now >= pending.expires_at || !pending.admission.is_active(now) {
                    state.pending_responder = None;
                    return Err(HandshakeAdmissionError::Expired.into());
                }
                if state
                    .driver
                    .as_ref()
                    .and_then(SessionDriver::epoch)
                    .is_some_and(|epoch| pending.epoch <= epoch)
                {
                    return Err(SecureRuntimeError::EpochRollback);
                }
                pending.handshake.validate_wire(&confirm)?;
                let pending = state
                    .pending_responder
                    .take()
                    .expect("validated pending responder");
                let (driver, _) = pending.handshake.complete_wire(&confirm, now)?;
                if driver.epoch() != Some(pending.epoch) {
                    return Err(SecureRuntimeError::EpochRollback);
                }
                install_active_generation(&mut state, driver, now)?;
                record_control_endpoint(&mut state, source, signaling_authenticated);
                state.active_confirm = Some(confirm);
                state.active_generation_confirmed = true;
                Ok(Vec::new())
            }
        }
    }

    fn challenge_hello(
        &self,
        source: SocketAddr,
        hello: Hello,
    ) -> Result<Vec<SecureControlAction>, SecureRuntimeError> {
        if self.initiator {
            return Err(SecureRuntimeError::InvalidRole);
        }
        if hello.version != PROTOCOL_VERSION {
            return Err(HandshakeError::UnsupportedVersion(hello.version).into());
        }
        if hello.profile != fuckipv6_secure_session::handshake::CLASSIC_PROFILE_ID {
            return Err(HandshakeError::UnsupportedProfile(hello.profile).into());
        }
        if !self.policy.supports(hello.suite_id) {
            return Err(HandshakeError::UnsupportedSuite(hello.suite_id).into());
        }
        let now = unix_timestamp()?;
        if now.abs_diff(hello.issued_at)
            > fuckipv6_secure_session::handshake::HANDSHAKE_TIMESTAMP_WINDOW_SECS
        {
            return Err(HandshakeError::TimestampOutsideWindow.into());
        }
        let binding = CookieBinding::from_hello(source, &hello)?;
        let cookie = self.cookie_key.issue(&binding, now);
        let frame = CookieChallengeFrame {
            responder_identity: self.local_identity.identity_id(),
            cookie,
        }
        .encode();
        Ok(vec![SecureControlAction {
            destination: source,
            frame,
            kind: "COOKIE_CHALLENGE",
        }])
    }

    fn accept_cookie_challenge(
        &self,
        state: &mut SecureState,
        source: SocketAddr,
        challenge: CookieChallengeFrame,
        signaling_authenticated: bool,
    ) -> Result<Vec<SecureControlAction>, SecureRuntimeError> {
        let peer_identity = fuckipv6_secure_session::handshake::identity_id(&self.expected_peer);
        if challenge.responder_identity != peer_identity {
            return Err(SecureRuntimeError::UnexpectedFrame {
                expected: "COOKIE_CHALLENGE for the configured peer",
            });
        }
        if !signaling_authenticated && !self.is_trusted_control_source(state, source) {
            return Err(SecureRuntimeError::UntrustedControlSource { actual: source });
        }
        let now = Instant::now();
        let (hello, expires_at) = {
            let Some(pending) = state.pending_initiator.as_ref() else {
                return Err(SecureRuntimeError::UnexpectedFrame { expected: "HELLO" });
            };
            (pending.hello.clone(), pending.expires_at)
        };
        if now >= expires_at {
            state.pending_initiator = None;
            return Err(HandshakeAdmissionError::Expired.into());
        }
        let frame = HelloWithCookieFrame {
            hello,
            cookie: challenge.cookie,
        }
        .encode();
        Ok(vec![SecureControlAction {
            destination: source,
            frame,
            kind: "HELLO_WITH_COOKIE",
        }])
    }

    fn is_trusted_control_source(&self, state: &SecureState, source: SocketAddr) -> bool {
        let source = canonical_endpoint(source);
        state.authenticated_peer == Some(source) || self.trusted_endpoints.contains(&source)
    }

    fn accept_hello_with_cookie(
        &self,
        state: &mut SecureState,
        source: SocketAddr,
        retry: HelloWithCookieFrame,
    ) -> Result<Vec<SecureControlAction>, SecureRuntimeError> {
        if self.initiator {
            return Err(SecureRuntimeError::InvalidRole);
        }
        let now = unix_timestamp()?;
        let binding = CookieBinding::from_hello(source, &retry.hello)?;
        self.cookie_key
            .verify(&binding, &retry.cookie.encode(), now)?;
        self.accept_authenticated_hello(state, source, retry.hello, true)
    }

    fn accept_initial_hello(
        &self,
        state: &mut SecureState,
        source: SocketAddr,
        hello: Hello,
    ) -> Result<Vec<SecureControlAction>, SecureRuntimeError> {
        let retry_hello = hello.clone();
        match self.accept_authenticated_hello(state, source, hello, false) {
            Err(SecureRuntimeError::HelloValidation(HelloValidationError::Busy))
            | Err(SecureRuntimeError::Admission(_)) => self.challenge_hello(source, retry_hello),
            result => result,
        }
    }

    fn accept_authenticated_hello(
        &self,
        state: &mut SecureState,
        source: SocketAddr,
        hello: Hello,
        record_admission_rejection: bool,
    ) -> Result<Vec<SecureControlAction>, SecureRuntimeError> {
        let now = Instant::now();
        if state
            .pending_responder
            .as_ref()
            .is_some_and(|pending| pending.hello == hello && pending.admission.is_active(now))
        {
            let pending = state
                .pending_responder
                .as_ref()
                .expect("active pending responder checked above");
            return Ok(vec![SecureControlAction {
                destination: source,
                frame: pending.accept_frame.clone(),
                kind: "ACCEPT",
            }]);
        }
        if state
            .pending_responder
            .as_ref()
            .is_some_and(|pending| now >= pending.expires_at || !pending.admission.is_active(now))
        {
            state.pending_responder = None;
        }

        if !self.policy.supports(hello.suite_id) {
            return Err(HandshakeError::UnsupportedSuite(hello.suite_id).into());
        }
        if state
            .driver
            .as_ref()
            .and_then(SessionDriver::suite)
            .is_some_and(|suite| suite.id() != hello.suite_id)
        {
            return Err(SecureRuntimeError::SuiteDowngrade);
        }

        let epoch = next_epoch(state.driver.as_ref())?;
        let _validation = self.handshake_admission.try_reserve_hello_validation()?;
        let admission = if record_admission_rejection {
            self.handshake_admission
                .try_reserve(source.ip(), hello.initiator_identity, now)?
        } else {
            self.handshake_admission.try_reserve_quiet(
                source.ip(),
                hello.initiator_identity,
                now,
            )?
        };
        let responder = state
            .responder
            .as_mut()
            .ok_or(SecureRuntimeError::InvalidRole)?;
        let issued_at = unix_timestamp()?;
        let (handshake, accept) = ResponderHandshake::accept(
            responder,
            &hello,
            self.endpoint_context,
            epoch,
            issued_at,
            self.install_config,
            None,
        )?;
        let accept = AcceptFrame {
            accept,
            responder_confirmation: handshake.local_confirmation(),
        };
        let accept_frame = accept.encode();
        state.pending_responder = Some(PendingResponder {
            handshake,
            hello,
            epoch,
            accept_frame: accept_frame.clone(),
            admission,
            expires_at: now + STAGED_GENERATION_TIMEOUT,
        });
        Ok(vec![SecureControlAction {
            destination: source,
            frame: accept_frame,
            kind: "ACCEPT",
        }])
    }

    /// Seal one plaintext into a complete v2 UDP datagram and return its
    /// authenticated destination.
    pub(crate) async fn seal(
        &self,
        plaintext: &[u8],
    ) -> Result<(SocketAddr, Vec<u8>), SecureRuntimeError> {
        let packet_len = plaintext
            .len()
            .checked_add(DATA_HEADER_LEN + AEAD_TAG_LEN)
            .filter(|len| *len <= MAX_DATA_PACKET_LEN)
            .ok_or(SecureRuntimeError::PayloadTooLarge {
                len: plaintext.len(),
            })?;
        let mut packet = vec![0u8; packet_len];
        packet[DATA_HEADER_LEN..DATA_HEADER_LEN + plaintext.len()].copy_from_slice(plaintext);
        let (destination, encoded_len) = self.seal_in_place(&mut packet, plaintext.len()).await?;
        packet.truncate(encoded_len);
        Ok((destination, packet))
    }

    /// Seal a plaintext already stored at `packet[DATA_HEADER_LEN..]` without
    /// allocating or copying into a second ciphertext buffer.
    pub(crate) async fn seal_in_place(
        &self,
        packet: &mut [u8],
        plaintext_len: usize,
    ) -> Result<(SocketAddr, usize), SecureRuntimeError> {
        let packet_len = plaintext_len
            .checked_add(DATA_HEADER_LEN + AEAD_TAG_LEN)
            .filter(|len| *len <= MAX_DATA_PACKET_LEN)
            .ok_or(SecureRuntimeError::PayloadTooLarge { len: plaintext_len })?;
        if packet.len() < packet_len {
            return Err(SecureRuntimeError::PacketBufferTooSmall {
                required: packet_len,
                actual: packet.len(),
            });
        }

        let mut state = self.lock_state(SecureLockOperation::Outbound).await;
        if state.revoked {
            return Err(SecureRuntimeError::Revoked);
        }
        if !state.active_generation_confirmed {
            return Err(SecureRuntimeError::NotEstablished);
        }
        let destination = state
            .authenticated_peer
            .ok_or(SecureRuntimeError::NotEstablished)?;
        let driver = state
            .driver
            .as_mut()
            .ok_or(SecureRuntimeError::NotEstablished)?;
        let encoded_len =
            driver.seal_in_place(&mut packet[..packet_len], plaintext_len, Instant::now())?;
        Ok((destination, encoded_len))
    }

    /// Reserve same-peer counters under the state lock, then release it before
    /// running AEAD. The outbound owner holds lifecycle permission through the
    /// ordered transport handoff.
    pub(crate) async fn seal_batch_in_place(
        &self,
        packets: &mut [&mut [u8]],
        plaintext_lens: &[usize],
    ) -> Result<SocketAddr, SecureRuntimeError> {
        if packets.len() != plaintext_lens.len() {
            return Err(SecureRuntimeError::PacketBufferTooSmall {
                required: plaintext_lens.len(),
                actual: packets.len(),
            });
        }
        for (packet, plaintext_len) in packets.iter().zip(plaintext_lens) {
            let packet_len = plaintext_len
                .checked_add(DATA_HEADER_LEN + AEAD_TAG_LEN)
                .filter(|len| *len <= MAX_DATA_PACKET_LEN)
                .ok_or(SecureRuntimeError::PayloadTooLarge {
                    len: *plaintext_len,
                })?;
            if packet.len() < packet_len {
                return Err(SecureRuntimeError::PacketBufferTooSmall {
                    required: packet_len,
                    actual: packet.len(),
                });
            }
        }

        let mut state = self.lock_state(SecureLockOperation::Outbound).await;
        if state.revoked {
            return Err(SecureRuntimeError::Revoked);
        }
        if !state.active_generation_confirmed {
            return Err(SecureRuntimeError::NotEstablished);
        }
        let destination = state
            .authenticated_peer
            .ok_or(SecureRuntimeError::NotEstablished)?;
        let driver = state
            .driver
            .as_mut()
            .ok_or(SecureRuntimeError::NotEstablished)?;
        let reserved = driver.reserve_in_place_batch(packets, plaintext_lens, Instant::now())?;
        drop(state);
        let bytes = plaintext_lens.iter().sum();
        run_cpu_bound_batch(packets.len(), bytes, || reserved.seal(packets))
            .map_err(DriverError::Data)?;
        Ok(destination)
    }

    /// Authenticate and decrypt a v2 data datagram carried over a relay.
    ///
    /// Relay transports do not expose the peer's original UDP source address,
    /// so callers must resolve the virtual source IP to the registered peer
    /// before invoking this method. AEAD authentication and replay protection
    /// still fail closed.
    pub(crate) async fn open_from_session(
        &self,
        packet: Vec<u8>,
    ) -> Result<Vec<u8>, SecureRuntimeError> {
        let mut state = self.lock_state(SecureLockOperation::Inbound).await;
        open_with_driver(&mut state, packet)
    }

    /// Authenticate relay ciphertext without forcing a `Bytes -> Vec` copy.
    ///
    /// A uniquely owned `Bytes` is converted to `BytesMut` in place. If the
    /// frame is shared, the codec ownership graph requires one copy before AEAD
    /// can decrypt in place; this fallback is explicit and does not happen for
    /// the normal single-consumer receive path. The returned plaintext is a
    /// zero-copy suffix of the authenticated receive allocation.
    #[allow(
        dead_code,
        reason = "wired into the owned-buffer dataplane in the next commit"
    )]
    pub(crate) async fn open_from_session_bytes(
        &self,
        packet: Bytes,
    ) -> Result<BytesMut, SecureRuntimeError> {
        let mut state = self.lock_state(SecureLockOperation::Inbound).await;
        let mut packet = match packet.try_into_mut() {
            Ok(packet) => packet,
            Err(packet) => BytesMut::from(packet.as_ref()),
        };
        let plaintext_len = open_with_driver_core(&mut state, &mut packet)?;
        Ok(extract_opened_plaintext_bytes(packet, plaintext_len))
    }

    /// Authenticate one direct UDP data packet and bind the peer's new source
    /// endpoint only after AEAD and replay validation have succeeded.
    #[allow(
        dead_code,
        reason = "retained for secure-session rebind regression coverage; production uses the in-place batch path"
    )]
    pub(crate) async fn open_from_source(
        &self,
        source: SocketAddr,
        packet: Vec<u8>,
    ) -> Result<Vec<u8>, SecureRuntimeError> {
        let mut state = self.lock_state(SecureLockOperation::Inbound).await;
        let plaintext = open_with_driver(&mut state, packet)?;
        state.authenticated_peer = Some(canonical_endpoint(source));
        Ok(plaintext)
    }

    /// Authenticate and decrypt one direct UDP frame in its existing allocation.
    ///
    /// On success the plaintext is moved to offset zero inside `packet`, but the
    /// packet allocation and capacity are retained. The caller must truncate its
    /// logical packet length to the returned plaintext length before delivery.
    #[allow(
        dead_code,
        reason = "wired into the owned-buffer dataplane in the next commit"
    )]
    pub(crate) async fn open_from_source_in_place(
        &self,
        source: SocketAddr,
        packet: &mut [u8],
    ) -> Result<usize, SecureRuntimeError> {
        let mut state = self.lock_state(SecureLockOperation::Inbound).await;
        let plaintext_len = open_with_driver_core(&mut state, packet)?;
        let plaintext_len = move_plaintext_to_front(packet, plaintext_len);
        state.authenticated_peer = Some(canonical_endpoint(source));
        Ok(plaintext_len)
    }

    /// Authenticate a direct UDP batch with one result per packet.
    ///
    /// The outer result covers state-level failures such as revocation or a
    /// missing session. Each inner result covers exactly one input packet, in
    /// input order. Active and retired epochs are attempted in one driver pass;
    /// staged epochs are retried per packet. A later failure therefore never
    /// rolls back or hides an earlier authenticated packet, including a packet
    /// whose replay counter has already been consumed.
    ///
    /// The production UDP delivery loop consumes these results in input order
    /// so one bad datagram cannot discard authenticated neighbors.
    #[allow(
        dead_code,
        reason = "wired into the batched UDP receiver in the next commit"
    )]
    pub(crate) async fn open_from_source_batch_per_packet_in_place(
        &self,
        source: SocketAddr,
        packets: &mut [&mut [u8]],
    ) -> Result<Vec<Result<usize, SecureRuntimeError>>, SecureRuntimeError> {
        if packets.is_empty() {
            return Ok(Vec::new());
        }
        let mut state = self.lock_state(SecureLockOperation::Inbound).await;
        if state.revoked {
            return Err(SecureRuntimeError::Revoked);
        }
        if state.driver.is_none() {
            return Err(SecureRuntimeError::NotEstablished);
        }

        let now = Instant::now();
        let bytes = packets
            .iter()
            .map(|packet| packet.len().saturating_sub(DATA_HEADER_LEN + AEAD_TAG_LEN))
            .sum();
        let count = packets.len();
        let active_results = {
            let driver = state
                .driver
                .as_mut()
                .expect("driver presence checked above");
            run_cpu_bound_batch(count, bytes, || {
                driver.open_independent_batch_per_packet_in_place(packets, now)
            })
        }?;
        let active_generation_confirmed = active_results.iter().any(Result::is_ok);
        let mut results = active_results
            .into_iter()
            .map(|result| {
                result.map_err(|error| SecureRuntimeError::Driver(DriverError::Data(error)))
            })
            .collect::<Vec<_>>();

        for (packet, result) in packets.iter_mut().zip(results.iter_mut()) {
            let retry_staged = matches!(
                result.as_ref(),
                Err(SecureRuntimeError::Driver(DriverError::Data(
                    SessionError::EpochMismatch | SessionError::UnknownEpoch
                )))
            );
            if retry_staged {
                *result = open_with_driver_core(&mut state, packet)
                    .map(|plaintext_len| move_plaintext_to_front(packet, plaintext_len));
            } else if let Ok(plaintext_len) = result {
                *plaintext_len = move_plaintext_to_front(packet, *plaintext_len);
            }
        }

        if active_generation_confirmed {
            state.active_generation_confirmed = true;
            state.initial_confirm = None;
        }
        if results.iter().any(Result::is_ok) {
            state.authenticated_peer = Some(canonical_endpoint(source));
        }
        Ok(results)
    }

    /// Return whether this state can own a control frame before its signature
    /// or key confirmation has been checked. The subsequent `handle_control`
    /// call remains responsible for all authentication.
    pub(crate) async fn matches_control(&self, message: &ControlMessage) -> bool {
        let state = self.lock_state(SecureLockOperation::Control).await;
        if state.revoked {
            return false;
        }
        let local_identity = self.local_identity.identity_id();
        let peer_identity = fuckipv6_secure_session::handshake::identity_id(&self.expected_peer);
        match message {
            ControlMessage::Hello(hello) => {
                !self.initiator
                    && hello.initiator_identity == peer_identity
                    && hello.responder_identity == local_identity
            }
            ControlMessage::HelloWithCookie(retry) => {
                !self.initiator
                    && retry.hello.initiator_identity == peer_identity
                    && retry.hello.responder_identity == local_identity
            }
            ControlMessage::CookieChallenge(challenge) => {
                self.initiator && challenge.responder_identity == peer_identity
            }
            ControlMessage::Accept(accept) => {
                self.initiator
                    && accept.accept.initiator_identity == local_identity
                    && accept.accept.responder_identity == peer_identity
            }
            ControlMessage::Confirm(confirm) => {
                if self.initiator {
                    return false;
                }
                state
                    .driver
                    .as_ref()
                    .and_then(SessionDriver::session_id)
                    .is_some_and(|session_id| session_id == confirm.session_id)
                    || state
                        .pending_responder
                        .as_ref()
                        .is_some_and(|pending| pending.handshake.session_id() == confirm.session_id)
            }
        }
    }

    /// Return whether an encrypted frame targets this endpoint's receiver
    /// index. This is only a routing hint; the production receiver never trusts
    /// it before AEAD and replay validation succeed.
    #[allow(
        dead_code,
        reason = "kept as a direct receiver-index regression oracle"
    )]
    pub(crate) fn handles_data_packet(&self, packet: &[u8]) -> bool {
        DataHeader::decode(packet)
            .is_ok_and(|header| header.receiver_index == self.local_receiver_index)
    }

    /// Receiver index used by the shared UDP receiver to select this session
    /// before any packet authentication work. The index is only a routing hint;
    /// `open_from_source` still authenticates the complete frame.
    #[allow(dead_code, reason = "wired into the receiver index in the next commit")]
    pub(crate) const fn local_receiver_index(&self) -> u32 {
        self.local_receiver_index
    }
}

/// Keep Rayon's synchronous worker wait off a multi-thread Tokio worker.
///
/// The client production runtimes are multi-thread runtimes. A
/// current-thread runtime cannot use `block_in_place`; it executes the batch
/// directly and should keep batches small or move the caller to a blocking
/// thread. No async mutex is held across an `await` in either branch.
fn run_cpu_bound_batch<T>(count: usize, bytes: usize, job: impl FnOnce() -> T) -> T {
    if !fuckipv6_secure_session::parallel_threshold_reached(count, bytes) {
        return job();
    }
    match tokio::runtime::Handle::try_current().map(|handle| handle.runtime_flavor()) {
        Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(job),
        _ => job(),
    }
}

fn open_with_driver(
    state: &mut SecureState,
    mut packet: Vec<u8>,
) -> Result<Vec<u8>, SecureRuntimeError> {
    let plaintext_len = open_with_driver_core(state, &mut packet)?;
    Ok(extract_opened_plaintext(packet, plaintext_len))
}

fn open_with_driver_core(
    state: &mut SecureState,
    packet: &mut [u8],
) -> Result<usize, SecureRuntimeError> {
    if state.revoked {
        return Err(SecureRuntimeError::Revoked);
    }
    let now = Instant::now();
    let active = state
        .driver
        .as_mut()
        .ok_or(SecureRuntimeError::NotEstablished)?
        .open_in_place(packet, now)
        .map(|plaintext| plaintext.len());
    match active {
        Ok(plaintext_len) => {
            // Authenticated traffic under the active generation proves that the
            // peer accepted this endpoint's CONFIRM. Initial CONFIRM retries can
            // now stop without weakening the established generation.
            state.active_generation_confirmed = true;
            state.initial_confirm = None;
            return Ok(plaintext_len);
        }
        Err(error) if is_unknown_epoch(&error) => {}
        Err(error) => return Err(error.into()),
    }

    if let Some(staged) = state.staged_initiator.as_mut() {
        let opened = staged
            .driver
            .open_in_place(packet, now)
            .map(|plaintext| plaintext.len());
        match opened {
            Ok(plaintext_len) => {
                // The responder sends first after installing a rekey. Receiving
                // one authenticated packet for the staged epoch is the commit
                // point that lets the initiator switch its send keys too.
                let staged = state
                    .staged_initiator
                    .take()
                    .expect("staged driver opened a packet");
                install_active_generation(state, staged.driver, now)?;
                state.active_generation_confirmed = true;
                return Ok(plaintext_len);
            }
            Err(error) if is_unknown_epoch(&error) => {}
            Err(error) => return Err(error.into()),
        }
    }

    prune_retired_generations(state, now);
    let epoch = DataHeader::decode(packet).map_err(DriverError::Data)?.epoch;
    let retired = state
        .retired
        .iter()
        .position(|retired| retired.epoch == epoch && now < retired.discard_at);
    if let Some(index) = retired {
        #[cfg(debug_assertions)]
        update_epoch_race_diagnostics(|diagnostics| {
            diagnostics.retired_epoch_open_attempts =
                diagnostics.retired_epoch_open_attempts.saturating_add(1);
        });
        let opened = state.retired[index]
            .driver
            .open_in_place(packet, now)
            .map(|plaintext| plaintext.len());
        return match opened {
            Ok(plaintext_len) => Ok(plaintext_len),
            Err(error) => Err(error.into()),
        };
    }

    #[cfg(debug_assertions)]
    update_epoch_race_diagnostics(|diagnostics| {
        diagnostics.missing_retired_epoch_slots =
            diagnostics.missing_retired_epoch_slots.saturating_add(1);
        diagnostics.last_missing_epoch = Some(epoch);
        diagnostics.last_active_epoch = state.driver.as_ref().and_then(SessionDriver::epoch);
        diagnostics.retired_slots_at_last_miss = state.retired.len();
    });
    Err(DriverError::Data(SessionError::UnknownEpoch).into())
}

/// Reuse the authenticated receive allocation as the plaintext result. The
/// plaintext starts immediately after the data header, so moving it to the
/// front avoids allocating and copying into a second `Vec`.
fn extract_opened_plaintext(mut packet: Vec<u8>, plaintext_len: usize) -> Vec<u8> {
    move_plaintext_to_front(&mut packet, plaintext_len);
    packet.truncate(plaintext_len);
    packet
}

/// Slice the authenticated plaintext out of the receive allocation instead of
/// shifting it to offset zero and copying the remainder.
fn extract_opened_plaintext_bytes(mut packet: BytesMut, plaintext_len: usize) -> BytesMut {
    debug_assert!(plaintext_len <= packet.len().saturating_sub(DATA_HEADER_LEN));
    let mut plaintext = packet.split_off(DATA_HEADER_LEN);
    plaintext.truncate(plaintext_len);
    plaintext
}

fn move_plaintext_to_front(packet: &mut [u8], plaintext_len: usize) -> usize {
    debug_assert!(plaintext_len <= packet.len().saturating_sub(DATA_HEADER_LEN));
    packet.copy_within(DATA_HEADER_LEN..DATA_HEADER_LEN + plaintext_len, 0);
    plaintext_len
}

fn record_control_endpoint(state: &mut SecureState, source: SocketAddr, via_signaling: bool) {
    // Signaling authenticates a virtual IP, not a reachable UDP endpoint.
    // It can bootstrap a relay-only session but must not replace a direct path.
    if !via_signaling || state.authenticated_peer.is_none() {
        state.authenticated_peer = Some(source);
    }
}

fn confirmation_action(
    confirmation: &InitiatorConfirmation,
    destination: SocketAddr,
) -> SecureControlAction {
    SecureControlAction {
        destination,
        frame: confirmation.confirm_frame.clone(),
        kind: "CONFIRM",
    }
}

fn prune_state(state: &mut SecureState, now: Instant) {
    if state
        .pending_initiator
        .as_ref()
        .is_some_and(|pending| now >= pending.expires_at)
    {
        state.pending_initiator = None;
    }
    if state
        .pending_responder
        .as_ref()
        .is_some_and(|pending| now >= pending.expires_at || !pending.admission.is_active(now))
    {
        state.pending_responder = None;
    }
    if state
        .initial_confirm
        .as_ref()
        .is_some_and(|confirmation| now >= confirmation.expires_at)
    {
        state.initial_confirm = None;
        // If the initial epoch-1 handshake was never confirmed by responder
        // traffic before timing out, drop the unconfirmed driver immediately
        // instead of stalling for 60s and then requesting epoch 2 against a
        // responder still expecting epoch 1.
        if !state.active_generation_confirmed {
            state.driver = None;
            state.active_since = None;
        }
    }
    if state
        .staged_initiator
        .as_ref()
        .is_some_and(|staged| now >= staged.confirmation.expires_at)
    {
        state.staged_initiator = None;
    }
    prune_retired_generations(state, now);
}

fn prune_retired_generations(state: &mut SecureState, now: Instant) {
    #[cfg(debug_assertions)]
    let before = state.retired.len();
    state
        .retired
        .retain(|generation| now < generation.discard_at);
    #[cfg(debug_assertions)]
    let pruned = before - state.retired.len();
    #[cfg(debug_assertions)]
    let evicted = state
        .retired
        .len()
        .saturating_sub(MAX_RETIRED_RECEIVE_EPOCHS);
    while state.retired.len() > MAX_RETIRED_RECEIVE_EPOCHS {
        state.retired.pop_back();
    }

    #[cfg(debug_assertions)]
    if pruned > 0 || evicted > 0 {
        update_epoch_race_diagnostics(|diagnostics| {
            diagnostics.retired_epochs_pruned = diagnostics
                .retired_epochs_pruned
                .saturating_add(pruned as u64);
            diagnostics.retired_epochs_evicted = diagnostics
                .retired_epochs_evicted
                .saturating_add(evicted as u64);
        });
    }
}

fn driver_rekey_due(driver: &SessionDriver, active_since: Option<Instant>, now: Instant) -> bool {
    driver.rekey_required(now)
        || active_since.is_some_and(|started| {
            now.saturating_duration_since(started)
                >= MAX_EPOCH_LIFETIME.saturating_sub(REKEY_LEAD_TIME)
        })
}

fn next_epoch(active: Option<&SessionDriver>) -> Result<u16, SecureRuntimeError> {
    let Some(active) = active else {
        return Ok(1);
    };
    active
        .epoch()
        .ok_or(SecureRuntimeError::Driver(DriverError::Closed))?
        .checked_add(1)
        .filter(|epoch| *epoch != 0)
        .ok_or(SecureRuntimeError::EpochExhausted)
}

fn install_active_generation(
    state: &mut SecureState,
    driver: SessionDriver,
    now: Instant,
) -> Result<(), SecureRuntimeError> {
    let new_epoch = driver
        .epoch()
        .ok_or(SecureRuntimeError::Driver(DriverError::Closed))?;
    if let Some(old) = state.driver.take() {
        let old_epoch = old
            .epoch()
            .ok_or(SecureRuntimeError::Driver(DriverError::Closed))?;
        if new_epoch <= old_epoch {
            state.driver = Some(old);
            return Err(SecureRuntimeError::EpochRollback);
        }
        state.retired.push_front(RetiredGeneration {
            driver: old,
            epoch: old_epoch,
            discard_at: now + RETIRED_EPOCH_GRACE,
        });
    }
    state.driver = Some(driver);
    prune_retired_generations(state, now);
    #[cfg(debug_assertions)]
    update_epoch_race_diagnostics(|diagnostics| {
        diagnostics.active_generation_installs =
            diagnostics.active_generation_installs.saturating_add(1);
    });
    state.active_generation_confirmed = false;
    state.active_since = Some(now);
    state.active_confirm = None;
    state.initial_confirm = None;
    Ok(())
}

fn is_unknown_epoch(error: &DriverError) -> bool {
    matches!(error, DriverError::Data(SessionError::UnknownEpoch))
}

/// Derive a receiver index from the ordered peer pair and the local role.
///
/// The index is a routing label, not identity or key material. Hashing both
/// public keys gives every peer pair its own index while still letting both
/// endpoints compute the same mapping without adding a negotiation field.
fn derive_receiver_index(role: u8, initiator: &[u8; 32], responder: &[u8; 32]) -> u32 {
    let mut hasher = blake3::Hasher::new_derive_key("fuckipv6-v2 classic receiver index v1");
    hasher.update(&[role]);
    hasher.update(initiator);
    hasher.update(responder);
    let hash = hasher.finalize();
    u32::from_be_bytes(hash.as_bytes()[..4].try_into().expect("four bytes"))
}

fn derive_receiver_indices(initiator: &[u8; 32], responder: &[u8; 32]) -> (u32, u32) {
    let mut initiator_index = derive_receiver_index(b'i', initiator, responder);
    let mut responder_index = derive_receiver_index(b'r', initiator, responder);
    if initiator_index == 0 {
        initiator_index = 1;
    }
    if responder_index == 0 || responder_index == initiator_index {
        responder_index = initiator_index.wrapping_add(1);
        if responder_index == 0 {
            responder_index = 2;
        }
    }
    (initiator_index, responder_index)
}

fn canonical_endpoint(endpoint: SocketAddr) -> SocketAddr {
    match endpoint {
        SocketAddr::V6(addr) => match addr.ip().to_ipv4_mapped() {
            Some(ipv4) => SocketAddr::new(IpAddr::V4(ipv4), addr.port()),
            None => endpoint,
        },
        SocketAddr::V4(_) => endpoint,
    }
}

fn canonical_endpoints(endpoints: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut result = Vec::with_capacity(endpoints.len());
    for endpoint in endpoints.iter().copied().map(canonical_endpoint) {
        push_unique(&mut result, endpoint);
    }
    result
}

fn push_unique<T: PartialEq>(items: &mut Vec<T>, item: T) {
    if !items.contains(&item) {
        items.push(item);
    }
}

fn hex_prefix(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn control_variant(message: &ControlMessage) -> &'static str {
    match message {
        ControlMessage::Hello(_) => "HELLO",
        ControlMessage::Accept(_) => "ACCEPT",
        ControlMessage::Confirm(_) => "CONFIRM",
        ControlMessage::CookieChallenge(_) => "COOKIE_CHALLENGE",
        ControlMessage::HelloWithCookie(_) => "HELLO_WITH_COOKIE",
    }
}

fn unix_timestamp() -> Result<u64, SecureRuntimeError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| SecureRuntimeError::InvalidSystemClock)
}
