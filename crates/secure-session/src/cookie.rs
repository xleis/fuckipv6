//! Stateless source-reachability cookies for protocol v2.
//!
//! A cookie is an HMAC-SHA-256 capability bound to the observed source
//! address, both handshake identity IDs, a hash of the initiator ephemeral
//! public key, and its issue time. The responder can therefore issue and later
//! validate a challenge without retaining per-client pre-handshake state.
//!
//! Cookies prove source reachability; they do not authenticate a peer and do
//! not make an exact `HELLO` replay impossible. A valid cookie must still pass
//! signature verification, the bounded handshake replay cache, and the
//! configured per-source/per-identity rate limits. Reusing a cookie for a
//! different source, identity, or ephemeral key fails the MAC.

use crate::handshake::Hello;
use crate::transcript::IDENTITY_ID_LEN;
use crate::PROTOCOL_VERSION;
use getrandom::fill as fill_random;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use thiserror::Error;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;
type ZeroizingCookieKey = Zeroizing<[u8; COOKIE_KEY_LEN]>;

/// Domain separating cookie MACs from all other v2 keyed operations.
pub const COOKIE_MAC_DOMAIN: &[u8] = b"fuckipv6-v2 stateless cookie mac";
/// Domain separating ephemeral-key hashes from identity and transcript hashes.
pub const EPHEMERAL_KEY_HASH_DOMAIN: &[u8] = b"fuckipv6-v2 ephemeral key hash";
/// Domain separating epoch-derived cookie keys from other HMAC uses.
const COOKIE_ROTATION_KEY_DOMAIN: &[u8] = b"fuckipv6-v2 cookie rotation key";
/// Version of the stateless cookie wire format.
pub const COOKIE_VERSION: u8 = 1;
/// Required cookie master-key length.
pub const COOKIE_KEY_LEN: usize = 32;
/// Size of the full HMAC-SHA-256 cookie tag.
pub const COOKIE_MAC_LEN: usize = 32;
/// Size of the big-endian issuance timestamp.
pub const COOKIE_TIMESTAMP_LEN: usize = 8;
/// Exact encoded cookie length: version, timestamp, and MAC.
pub const COOKIE_WIRE_LEN: usize = 1 + COOKIE_TIMESTAMP_LEN + COOKIE_MAC_LEN;
/// Default maximum age of a valid cookie.
pub const COOKIE_LIFETIME_SECS: u64 = 30;
/// Default maximum accepted future skew for a cookie timestamp.
pub const COOKIE_FUTURE_SKEW_SECS: u64 = 2;
/// Production cookie-key rotation interval.
///
/// The value must not be shorter than the cookie lifetime so that an
/// unexpired cookie can cross at most one rotation boundary and remain
/// verifiable with the current or immediately previous generation.
pub const COOKIE_KEY_ROTATION_SECS: u64 = 60;
/// Defensive upper bound for a configurable cookie lifetime.
pub const MAX_COOKIE_LIFETIME_SECS: u64 = 300;
/// Challenge packet kind. It is distinct from v2 data and rekey frames.
pub const COOKIE_CHALLENGE_KIND: u8 = 0x21;
/// Challenge prefix containing kind and protocol version.
pub const COOKIE_CHALLENGE_HEADER_LEN: usize = 2;
/// Exact challenge response length.
pub const COOKIE_CHALLENGE_WIRE_LEN: usize = COOKIE_CHALLENGE_HEADER_LEN + COOKIE_WIRE_LEN;

/// A canonical network source address bound into a cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceAddress {
    /// IPv4 address and UDP/control source port.
    Ipv4 { address: [u8; 4], port: u16 },
    /// IPv6 address and UDP/control source port.
    Ipv6 { address: [u8; 16], port: u16 },
}

impl SourceAddress {
    fn encode(self) -> [u8; 19] {
        let mut encoded = [0u8; 19];
        match self {
            Self::Ipv4 { address, port } => {
                encoded[0] = 4;
                encoded[1..3].copy_from_slice(&port.to_be_bytes());
                encoded[3..7].copy_from_slice(&address);
            }
            Self::Ipv6 { address, port } => {
                encoded[0] = 6;
                encoded[1..3].copy_from_slice(&port.to_be_bytes());
                encoded[3..19].copy_from_slice(&address);
            }
        }
        encoded
    }
}

impl From<SocketAddr> for SourceAddress {
    fn from(value: SocketAddr) -> Self {
        match value.ip() {
            IpAddr::V4(address) => Self::Ipv4 {
                address: address.octets(),
                port: value.port(),
            },
            IpAddr::V6(address) => Self::Ipv6 {
                address: address.octets(),
                port: value.port(),
            },
        }
    }
}

/// Public fields bound by one cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CookieBinding {
    source: SourceAddress,
    initiator_identity: [u8; IDENTITY_ID_LEN],
    responder_identity: [u8; IDENTITY_ID_LEN],
    ephemeral_key_hash: [u8; 32],
}

impl CookieBinding {
    /// Bind an observed source address, both identity IDs, and an ephemeral
    /// public-key hash.
    pub fn new(
        source: SourceAddress,
        initiator_identity: [u8; IDENTITY_ID_LEN],
        responder_identity: [u8; IDENTITY_ID_LEN],
        ephemeral_key_hash: [u8; 32],
    ) -> Result<Self, CookieError> {
        if initiator_identity == [0; IDENTITY_ID_LEN] {
            return Err(CookieError::InvalidIdentity("initiator"));
        }
        if responder_identity == [0; IDENTITY_ID_LEN] {
            return Err(CookieError::InvalidIdentity("responder"));
        }
        if initiator_identity == responder_identity {
            return Err(CookieError::DuplicateIdentity);
        }
        if ephemeral_key_hash == [0; 32] {
            return Err(CookieError::InvalidEphemeralKeyHash);
        }
        Ok(Self {
            source,
            initiator_identity,
            responder_identity,
            ephemeral_key_hash,
        })
    }

    /// Build a binding directly from a parsed classic `HELLO`.
    pub fn from_hello(source: SocketAddr, hello: &Hello) -> Result<Self, CookieError> {
        Self::new(
            source.into(),
            hello.initiator_identity,
            hello.responder_identity,
            ephemeral_key_hash(&hello.initiator_ephemeral_public),
        )
    }

    /// Source address bound into this cookie.
    pub const fn source(self) -> SourceAddress {
        self.source
    }
}

/// Domain-separated SHA-256 hash of an initiator ephemeral public key.
///
/// The API accepts a byte slice because the future X-Wing public key is larger
/// than the classic X25519 key; it does not interpret key-group encoding.
pub fn ephemeral_key_hash(public_key: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    update_field(|bytes| hasher.update(bytes), EPHEMERAL_KEY_HASH_DOMAIN);
    update_field(|bytes| hasher.update(bytes), public_key);
    hasher.finalize().into()
}

/// A stateless cookie in canonical wire representation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Cookie {
    issued_at: u64,
    mac: [u8; COOKIE_MAC_LEN],
}

impl Cookie {
    /// Unix issue time authenticated by this cookie.
    pub const fn issued_at(self) -> u64 {
        self.issued_at
    }

    /// Encode the exact 41-byte cookie representation.
    pub fn encode(self) -> [u8; COOKIE_WIRE_LEN] {
        let mut encoded = [0u8; COOKIE_WIRE_LEN];
        encoded[0] = COOKIE_VERSION;
        encoded[1..1 + COOKIE_TIMESTAMP_LEN].copy_from_slice(&self.issued_at.to_be_bytes());
        encoded[1 + COOKIE_TIMESTAMP_LEN..].copy_from_slice(&self.mac);
        encoded
    }

    /// Decode an exact cookie representation, rejecting truncation and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CookieError> {
        if bytes.len() < COOKIE_WIRE_LEN {
            return Err(CookieError::Truncated {
                expected: COOKIE_WIRE_LEN,
                actual: bytes.len(),
            });
        }
        if bytes.len() > COOKIE_WIRE_LEN {
            return Err(CookieError::TrailingBytes {
                trailing: bytes.len() - COOKIE_WIRE_LEN,
            });
        }
        if bytes[0] != COOKIE_VERSION {
            return Err(CookieError::UnsupportedCookieVersion(bytes[0]));
        }

        let mut issued_at = [0u8; COOKIE_TIMESTAMP_LEN];
        issued_at.copy_from_slice(&bytes[1..1 + COOKIE_TIMESTAMP_LEN]);
        let mut mac = [0u8; COOKIE_MAC_LEN];
        mac.copy_from_slice(&bytes[1 + COOKIE_TIMESTAMP_LEN..]);
        Ok(Self {
            issued_at: u64::from_be_bytes(issued_at),
            mac,
        })
    }
}

impl fmt::Debug for Cookie {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Cookie")
            .field("issued_at", &self.issued_at)
            .field("mac", &"<redacted>")
            .finish()
    }
}

/// Successful stateless cookie validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedCookie {
    /// Authenticated Unix issue time.
    pub issued_at: u64,
}

/// Validity policy applied by a cookie verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CookiePolicy {
    /// Maximum age from the authenticated issue time.
    pub lifetime_secs: u64,
    /// Maximum timestamp lead accepted for clock skew.
    pub future_skew_secs: u64,
}

impl CookiePolicy {
    /// Construct a bounded policy.
    pub fn new(lifetime_secs: u64, future_skew_secs: u64) -> Result<Self, CookieError> {
        if lifetime_secs == 0 || lifetime_secs > MAX_COOKIE_LIFETIME_SECS {
            return Err(CookieError::InvalidCookiePolicy);
        }
        if future_skew_secs > lifetime_secs {
            return Err(CookieError::InvalidCookiePolicy);
        }
        Ok(Self {
            lifetime_secs,
            future_skew_secs,
        })
    }
}

impl Default for CookiePolicy {
    fn default() -> Self {
        Self {
            lifetime_secs: COOKIE_LIFETIME_SECS,
            future_skew_secs: COOKIE_FUTURE_SKEW_SECS,
        }
    }
}

enum CookieKeyMaterial {
    Static(ZeroizingCookieKey),
    Rotating {
        root_secret: ZeroizingCookieKey,
        rotation_interval_secs: u64,
        state: Mutex<Option<RotationState>>,
    },
}

struct RotationState {
    epoch: u64,
    current: ZeroizingCookieKey,
    previous: Option<ZeroizingCookieKey>,
}

/// Secret key and validity policy used to issue and validate stateless cookies.
pub struct CookieKey {
    material: CookieKeyMaterial,
    policy: CookiePolicy,
}

impl CookieKey {
    /// Construct a key from caller-provided entropy with the default policy.
    pub fn from_bytes(bytes: [u8; COOKIE_KEY_LEN]) -> Result<Self, CookieError> {
        Self::from_bytes_with_policy(bytes, CookiePolicy::default())
    }

    /// Construct a key from caller-provided entropy and an explicit policy.
    pub fn from_bytes_with_policy(
        bytes: [u8; COOKIE_KEY_LEN],
        policy: CookiePolicy,
    ) -> Result<Self, CookieError> {
        let bytes = Zeroizing::new(bytes);
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(CookieError::InvalidCookieKey);
        }
        Ok(Self {
            material: CookieKeyMaterial::Static(bytes),
            policy,
        })
    }

    /// Construct a deterministic rotating cookie key for tests and deployments
    /// that provide their own root secret.
    ///
    /// The root secret is expanded with HMAC-SHA-256 into the current and
    /// previous epoch keys. Only those two derived keys are retained. The
    /// rotation interval must be at least the cookie lifetime so an unexpired
    /// cookie can cross at most one epoch boundary.
    pub fn from_bytes_with_rotation(
        bytes: [u8; COOKIE_KEY_LEN],
        policy: CookiePolicy,
        rotation_interval_secs: u64,
    ) -> Result<Self, CookieError> {
        let bytes = Zeroizing::new(bytes);
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(CookieError::InvalidCookieKey);
        }
        if rotation_interval_secs < policy.lifetime_secs {
            return Err(CookieError::InvalidCookieRotationInterval);
        }
        Ok(Self {
            material: CookieKeyMaterial::Rotating {
                root_secret: bytes,
                rotation_interval_secs,
                state: Mutex::new(None),
            },
            policy,
        })
    }

    /// Generate a random rotating cookie key and the default validity policy
    /// from OS entropy.
    pub fn generate() -> Result<Self, CookieError> {
        let mut bytes = [0u8; COOKIE_KEY_LEN];
        fill_random(&mut bytes).map_err(|_| CookieError::RandomnessUnavailable)?;
        Self::from_bytes_with_rotation(bytes, CookiePolicy::default(), COOKIE_KEY_ROTATION_SECS)
    }

    /// Validity policy enforced by this key.
    pub const fn policy(&self) -> CookiePolicy {
        self.policy
    }

    /// Issue a cookie for one binding at `now` (Unix seconds).
    pub fn issue(&self, binding: &CookieBinding, now: u64) -> Cookie {
        let (current, _) = self.current_and_previous_keys(now);
        let mac = cookie_mac(&current, binding, now);
        Cookie {
            issued_at: now,
            mac,
        }
    }

    /// Validate a cookie against the exact binding and local trusted time.
    ///
    /// The MAC is checked before the timestamp. Acceptance always means the
    /// caller should continue with signature verification and handshake replay
    /// detection; a stateless cookie is not an authentication credential.
    pub fn verify(
        &self,
        binding: &CookieBinding,
        encoded: &[u8],
        now: u64,
    ) -> Result<VerifiedCookie, CookieError> {
        let cookie = Cookie::decode(encoded)?;
        let (current, previous) = self.current_and_previous_keys(now);
        let previous_matches = previous
            .as_ref()
            .map(|key| cookie_mac_matches(key, binding, &cookie))
            .unwrap_or(false);
        if !cookie_mac_matches(&current, binding, &cookie) && !previous_matches {
            return Err(CookieError::InvalidMac);
        }

        if cookie.issued_at > now.saturating_add(self.policy.future_skew_secs) {
            return Err(CookieError::NotYetValid);
        }
        if now.saturating_sub(cookie.issued_at) > self.policy.lifetime_secs {
            return Err(CookieError::Expired);
        }
        Ok(VerifiedCookie {
            issued_at: cookie.issued_at,
        })
    }

    fn current_and_previous_keys(
        &self,
        now: u64,
    ) -> (ZeroizingCookieKey, Option<ZeroizingCookieKey>) {
        match &self.material {
            CookieKeyMaterial::Static(bytes) => (bytes.clone(), None),
            CookieKeyMaterial::Rotating {
                root_secret,
                rotation_interval_secs,
                state,
            } => {
                let target_epoch = now / rotation_interval_secs;
                let mut state = state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if state
                    .as_ref()
                    .map(|rotation| target_epoch > rotation.epoch)
                    .unwrap_or(true)
                {
                    let previous = target_epoch
                        .checked_sub(1)
                        .map(|epoch| derive_rotation_key(root_secret, epoch));
                    *state = Some(RotationState {
                        epoch: target_epoch,
                        current: derive_rotation_key(root_secret, target_epoch),
                        previous,
                    });
                }

                let rotation = state.as_ref().expect("rotation state is initialized");
                (rotation.current.clone(), rotation.previous.clone())
            }
        }
    }
}

impl fmt::Debug for CookieKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CookieKey")
            .field("material", &"<redacted>")
            .field("policy", &self.policy)
            .finish()
    }
}

/// Encode a cookie challenge only when it cannot amplify the triggering packet.
///
/// `trigger_len` must be the complete observed request length. If the challenge
/// is larger, no bytes are written and the caller must silently drop the request.
pub fn encode_cookie_challenge(
    cookie: &Cookie,
    trigger_len: usize,
    output: &mut [u8],
) -> Result<usize, CookieError> {
    if trigger_len < COOKIE_CHALLENGE_WIRE_LEN {
        return Err(CookieError::AmplificationBlocked {
            trigger_len,
            response_len: COOKIE_CHALLENGE_WIRE_LEN,
        });
    }
    if output.len() < COOKIE_CHALLENGE_WIRE_LEN {
        return Err(CookieError::BufferTooSmall {
            needed: COOKIE_CHALLENGE_WIRE_LEN,
            actual: output.len(),
        });
    }

    output[0] = COOKIE_CHALLENGE_KIND;
    output[1] = PROTOCOL_VERSION;
    output[COOKIE_CHALLENGE_HEADER_LEN..COOKIE_CHALLENGE_WIRE_LEN]
        .copy_from_slice(&cookie.encode());
    Ok(COOKIE_CHALLENGE_WIRE_LEN)
}

/// Decode one exact cookie challenge frame.
pub fn decode_cookie_challenge(bytes: &[u8]) -> Result<Cookie, CookieError> {
    if bytes.len() < COOKIE_CHALLENGE_HEADER_LEN {
        return Err(CookieError::Truncated {
            expected: COOKIE_CHALLENGE_WIRE_LEN,
            actual: bytes.len(),
        });
    }
    if bytes.len() > COOKIE_CHALLENGE_WIRE_LEN {
        return Err(CookieError::TrailingBytes {
            trailing: bytes.len() - COOKIE_CHALLENGE_WIRE_LEN,
        });
    }
    if bytes.len() < COOKIE_CHALLENGE_WIRE_LEN {
        return Err(CookieError::Truncated {
            expected: COOKIE_CHALLENGE_WIRE_LEN,
            actual: bytes.len(),
        });
    }
    if bytes[0] != COOKIE_CHALLENGE_KIND {
        return Err(CookieError::UnexpectedChallengeKind(bytes[0]));
    }
    if bytes[1] != PROTOCOL_VERSION {
        return Err(CookieError::UnsupportedProtocolVersion(bytes[1]));
    }
    Cookie::decode(&bytes[COOKIE_CHALLENGE_HEADER_LEN..])
}

/// Errors returned while issuing, encoding, or validating stateless cookies.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CookieError {
    #[error("operating system randomness is unavailable")]
    RandomnessUnavailable,
    #[error("cookie key must not be all zero")]
    InvalidCookieKey,
    #[error("cookie lifetime must be 1..=300 seconds and future skew must not exceed it")]
    InvalidCookiePolicy,
    #[error("cookie rotation interval must be at least the cookie lifetime")]
    InvalidCookieRotationInterval,
    #[error("{0} identity must not be all zero")]
    InvalidIdentity(&'static str),
    #[error("initiator and responder identities must differ")]
    DuplicateIdentity,
    #[error("ephemeral key hash must not be all zero")]
    InvalidEphemeralKeyHash,
    #[error("cookie is {actual} bytes; expected exactly {expected}")]
    Truncated { expected: usize, actual: usize },
    #[error("cookie has {trailing} trailing byte(s)")]
    TrailingBytes { trailing: usize },
    #[error("unsupported cookie version {0}")]
    UnsupportedCookieVersion(u8),
    #[error("cookie MAC is invalid")]
    InvalidMac,
    #[error("cookie timestamp is too far in the future")]
    NotYetValid,
    #[error("cookie has expired")]
    Expired,
    #[error("unsupported cookie challenge protocol version {0}")]
    UnsupportedProtocolVersion(u8),
    #[error("unexpected cookie challenge kind {0:#04x}")]
    UnexpectedChallengeKind(u8),
    #[error(
        "refusing {response_len}-byte cookie challenge for {trigger_len}-byte trigger (amplification)"
    )]
    AmplificationBlocked {
        trigger_len: usize,
        response_len: usize,
    },
    #[error("output buffer is {actual} bytes; {needed} bytes are required")]
    BufferTooSmall { needed: usize, actual: usize },
}

fn cookie_mac(
    key: &[u8; COOKIE_KEY_LEN],
    binding: &CookieBinding,
    issued_at: u64,
) -> [u8; COOKIE_MAC_LEN] {
    let mut mac =
        HmacSha256::new_from_slice(key).expect("cookie keys always have a valid HMAC key length");
    update_cookie_fields(&mut mac, binding, issued_at);
    mac.finalize().into_bytes().into()
}

fn cookie_mac_matches(
    key: &[u8; COOKIE_KEY_LEN],
    binding: &CookieBinding,
    cookie: &Cookie,
) -> bool {
    let mut verifier =
        HmacSha256::new_from_slice(key).expect("cookie keys always have a valid HMAC key length");
    update_cookie_fields(&mut verifier, binding, cookie.issued_at);
    verifier.verify_slice(&cookie.mac).is_ok()
}

fn derive_rotation_key(root_secret: &[u8; COOKIE_KEY_LEN], epoch: u64) -> ZeroizingCookieKey {
    let mut derivation = HmacSha256::new_from_slice(root_secret)
        .expect("cookie root secrets always have a valid HMAC key length");
    update_field(|bytes| derivation.update(bytes), COOKIE_ROTATION_KEY_DOMAIN);
    derivation.update(&epoch.to_be_bytes());
    Zeroizing::new(derivation.finalize().into_bytes().into())
}

fn update_cookie_fields(mac: &mut HmacSha256, binding: &CookieBinding, issued_at: u64) {
    update_field(|bytes| mac.update(bytes), COOKIE_MAC_DOMAIN);
    update_field(|bytes| mac.update(bytes), &[PROTOCOL_VERSION]);
    update_field(|bytes| mac.update(bytes), &[COOKIE_VERSION]);
    update_field(|bytes| mac.update(bytes), &binding.source.encode());
    update_field(|bytes| mac.update(bytes), &binding.initiator_identity);
    update_field(|bytes| mac.update(bytes), &binding.responder_identity);
    update_field(|bytes| mac.update(bytes), &binding.ephemeral_key_hash);
    update_field(|bytes| mac.update(bytes), &issued_at.to_be_bytes());
}

fn update_field(mut update: impl FnMut(&[u8]), value: &[u8]) {
    let len = u16::try_from(value.len()).expect("cookie canonical fields fit in u16");
    update(&len.to_be_bytes());
    update(value);
}
