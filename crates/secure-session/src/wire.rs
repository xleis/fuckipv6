//! Canonical UDP wire encoding for the experimental classic v2 handshake.
//!
//! Handshake control frames are intentionally separate from encrypted data
//! packets. They use a fixed magic prefix so the client can route them before
//! attempting postcard decoding of legacy datagrams. Every frame has an exact
//! body length and rejects unsupported versions, kinds, flags, reserved bytes,
//! truncation, and trailing data.

use crate::confirmation::{ConfirmationTag, CONFIRMATION_LEN};
use crate::cookie::{Cookie, CookieError, COOKIE_WIRE_LEN};
use crate::handshake::{
    Accept, Hello, ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, HANDSHAKE_NONCE_LEN,
    X25519_PUBLIC_KEY_LEN,
};
use crate::transcript::{
    TranscriptHash, ENDPOINT_CONTEXT_HASH_LEN, IDENTITY_ID_LEN, TRANSCRIPT_HASH_LEN,
};
use crate::{PROTOCOL_VERSION, SESSION_ID_LEN};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use thiserror::Error;

/// Four-byte prefix identifying a handshake control datagram.
pub const CONTROL_MAGIC: [u8; 4] = *b"FKV2";
/// Fixed handshake control-frame header length.
pub const CONTROL_HEADER_LEN: usize = 12;
/// Canonical encoded `HELLO` body length.
pub const HELLO_BODY_LEN: usize = 1
    + 1
    + 2
    + (2 * IDENTITY_ID_LEN)
    + X25519_PUBLIC_KEY_LEN
    + HANDSHAKE_NONCE_LEN
    + 8
    + ENDPOINT_CONTEXT_HASH_LEN
    + ED25519_SIGNATURE_LEN;
/// Canonical encoded `ACCEPT` plus responder confirmation body length.
pub const ACCEPT_BODY_LEN: usize = 1
    + 1
    + 2
    + SESSION_ID_LEN
    + 2
    + (2 * IDENTITY_ID_LEN)
    + (2 * X25519_PUBLIC_KEY_LEN)
    + (2 * HANDSHAKE_NONCE_LEN)
    + 8
    + 8
    + ENDPOINT_CONTEXT_HASH_LEN
    + ED25519_SIGNATURE_LEN
    + CONFIRMATION_LEN;
/// Canonical encoded initiator confirmation body length.
pub const CONFIRM_BODY_LEN: usize = SESSION_ID_LEN + TRANSCRIPT_HASH_LEN + CONFIRMATION_LEN;
/// Canonical cookie challenge body length.
pub const COOKIE_CHALLENGE_BODY_LEN: usize = IDENTITY_ID_LEN + COOKIE_WIRE_LEN;
/// Canonical cookie retry HELLO body length.
pub const HELLO_WITH_COOKIE_BODY_LEN: usize = HELLO_BODY_LEN + COOKIE_WIRE_LEN;
/// Largest accepted handshake control frame.
pub const MAX_CONTROL_FRAME_LEN: usize = CONTROL_HEADER_LEN + ACCEPT_BODY_LEN;

const HELLO_KIND: u8 = 0x01;
const ACCEPT_KIND: u8 = 0x02;
const CONFIRM_KIND: u8 = 0x03;
const COOKIE_CHALLENGE_KIND: u8 = 0x04;
const HELLO_WITH_COOKIE_KIND: u8 = 0x05;

/// Recognized handshake control-frame kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlKind {
    Hello,
    Accept,
    Confirm,
    CookieChallenge,
    HelloWithCookie,
}

impl ControlKind {
    const fn wire_value(self) -> u8 {
        match self {
            Self::Hello => HELLO_KIND,
            Self::Accept => ACCEPT_KIND,
            Self::Confirm => CONFIRM_KIND,
            Self::CookieChallenge => COOKIE_CHALLENGE_KIND,
            Self::HelloWithCookie => HELLO_WITH_COOKIE_KIND,
        }
    }

    const fn body_len(self) -> usize {
        match self {
            Self::Hello => HELLO_BODY_LEN,
            Self::Accept => ACCEPT_BODY_LEN,
            Self::Confirm => CONFIRM_BODY_LEN,
            Self::CookieChallenge => COOKIE_CHALLENGE_BODY_LEN,
            Self::HelloWithCookie => HELLO_WITH_COOKIE_BODY_LEN,
        }
    }

    fn from_wire(value: u8) -> Result<Self, ControlCodecError> {
        match value {
            HELLO_KIND => Ok(Self::Hello),
            ACCEPT_KIND => Ok(Self::Accept),
            CONFIRM_KIND => Ok(Self::Confirm),
            COOKIE_CHALLENGE_KIND => Ok(Self::CookieChallenge),
            HELLO_WITH_COOKIE_KIND => Ok(Self::HelloWithCookie),
            other => Err(ControlCodecError::UnknownKind(other)),
        }
    }
}

/// A decoded handshake control frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlMessage {
    Hello(Hello),
    Accept(AcceptFrame),
    Confirm(ConfirmFrame),
    CookieChallenge(CookieChallengeFrame),
    HelloWithCookie(HelloWithCookieFrame),
}

/// Stateless cookie challenge bound to the responder identity for routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CookieChallengeFrame {
    pub responder_identity: [u8; IDENTITY_ID_LEN],
    pub cookie: Cookie,
}

impl CookieChallengeFrame {
    /// Encode this challenge as a canonical `FKV2` control frame.
    pub fn encode(self) -> Vec<u8> {
        let mut out = new_frame(ControlKind::CookieChallenge);
        out.extend_from_slice(&self.responder_identity);
        out.extend_from_slice(&self.cookie.encode());
        out
    }

    fn decode(body: &[u8]) -> Result<Self, ControlCodecError> {
        let mut cursor = Cursor::new(body);
        let responder_identity = cursor.array::<IDENTITY_ID_LEN>();
        let cookie = Cookie::decode(cursor.bytes(COOKIE_WIRE_LEN))?;
        debug_assert!(cursor.is_finished());
        Ok(Self {
            responder_identity,
            cookie,
        })
    }
}

/// Authenticated HELLO retried with a stateless source-reachability cookie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloWithCookieFrame {
    pub hello: Hello,
    pub cookie: Cookie,
}

impl HelloWithCookieFrame {
    /// Encode this cookie-bound HELLO as a canonical `FKV2` control frame.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = new_frame(ControlKind::HelloWithCookie);
        out.extend_from_slice(&self.hello.encode_body());
        out.extend_from_slice(&self.cookie.encode());
        out
    }

    fn decode(body: &[u8]) -> Result<Self, ControlCodecError> {
        let (hello_body, cookie_body) = body.split_at(HELLO_BODY_LEN);
        Ok(Self {
            hello: Hello::decode_body(hello_body)?,
            cookie: Cookie::decode(cookie_body)?,
        })
    }
}

/// Signed responder acceptance plus the responder's key-confirmation tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptFrame {
    pub accept: Accept,
    pub responder_confirmation: ConfirmationTag,
}

/// Initiator key confirmation bound to the negotiated session and transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmFrame {
    pub session_id: [u8; SESSION_ID_LEN],
    pub transcript_hash: TranscriptHash,
    pub initiator_confirmation: ConfirmationTag,
}

/// Errors returned by the handshake control-frame parser.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ControlCodecError {
    #[error("handshake control frame is shorter than its fixed header")]
    Truncated,
    #[error("handshake control frame exceeds the {max}-byte limit")]
    Oversized { max: usize },
    #[error("invalid handshake control magic")]
    InvalidMagic,
    #[error("unsupported handshake control version {found}; expected {expected}")]
    UnsupportedVersion { found: u8, expected: u8 },
    #[error("unknown handshake control frame kind {0:#04x}")]
    UnknownKind(u8),
    #[error("handshake control frame has non-zero flags or reserved bytes")]
    NonZeroReserved,
    #[error("handshake control body length is {declared}, expected {expected}")]
    InvalidBodyLength { declared: usize, expected: usize },
    #[error("handshake control frame has {trailing} trailing byte(s)")]
    TrailingBytes { trailing: usize },
    #[error("invalid handshake cookie: {0}")]
    Cookie(#[from] CookieError),
    #[error("handshake public key must be exactly {expected} bytes")]
    InvalidPublicKeyLength { expected: usize },
    #[error("endpoint context network ID must not be empty")]
    EmptyNetworkId,
    #[error("endpoint context {0} must contain at least one virtual IP")]
    MissingVirtualIps(&'static str),
    #[error("endpoint context field {0} exceeds the 65535-byte limit")]
    ContextFieldTooLong(&'static str),
}

impl Hello {
    /// Encode this `HELLO` into a canonical handshake control frame.
    pub fn encode_control(&self) -> Vec<u8> {
        let mut out = new_frame(ControlKind::Hello);
        out.extend_from_slice(&self.encode_body());
        out
    }

    /// Decode an exact canonical handshake control frame as `HELLO`.
    pub fn decode_control(bytes: &[u8]) -> Result<Self, ControlCodecError> {
        Self::decode_body(frame_body(bytes, ControlKind::Hello)?)
    }

    fn encode_body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HELLO_BODY_LEN);
        out.push(self.version);
        out.push(self.profile);
        out.extend_from_slice(&self.suite_id.to_be_bytes());
        out.extend_from_slice(&self.initiator_identity);
        out.extend_from_slice(&self.responder_identity);
        out.extend_from_slice(&self.initiator_ephemeral_public);
        out.extend_from_slice(&self.initiator_nonce);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.endpoint_context_hash);
        out.extend_from_slice(&self.signature);
        out
    }

    fn decode_body(body: &[u8]) -> Result<Self, ControlCodecError> {
        let mut cursor = Cursor::new(body);
        let version = cursor.u8();
        let profile = cursor.u8();
        let suite_id = cursor.u16();
        let initiator_identity = cursor.array::<IDENTITY_ID_LEN>();
        let responder_identity = cursor.array::<IDENTITY_ID_LEN>();
        let initiator_ephemeral_public = cursor.array::<X25519_PUBLIC_KEY_LEN>();
        let initiator_nonce = cursor.array::<HANDSHAKE_NONCE_LEN>();
        let issued_at = cursor.u64();
        let endpoint_context_hash = cursor.array::<ENDPOINT_CONTEXT_HASH_LEN>();
        let signature = cursor.array::<ED25519_SIGNATURE_LEN>();
        debug_assert!(cursor.is_finished());
        Ok(Self {
            version,
            profile,
            suite_id,
            initiator_identity,
            responder_identity,
            initiator_ephemeral_public,
            initiator_nonce,
            issued_at,
            endpoint_context_hash,
            signature,
        })
    }
}

impl AcceptFrame {
    /// Encode this acceptance and responder confirmation into a canonical frame.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = new_frame(ControlKind::Accept);
        let accept = &self.accept;
        out.push(accept.version);
        out.push(accept.profile);
        out.extend_from_slice(&accept.suite_id.to_be_bytes());
        out.extend_from_slice(&accept.session_id);
        out.extend_from_slice(&accept.epoch.to_be_bytes());
        out.extend_from_slice(&accept.initiator_identity);
        out.extend_from_slice(&accept.responder_identity);
        out.extend_from_slice(&accept.initiator_ephemeral_public);
        out.extend_from_slice(&accept.responder_ephemeral_public);
        out.extend_from_slice(&accept.initiator_nonce);
        out.extend_from_slice(&accept.responder_nonce);
        out.extend_from_slice(&accept.hello_issued_at.to_be_bytes());
        out.extend_from_slice(&accept.issued_at.to_be_bytes());
        out.extend_from_slice(&accept.endpoint_context_hash);
        out.extend_from_slice(&accept.signature);
        out.extend_from_slice(self.responder_confirmation.as_bytes());
        out
    }

    fn decode(body: &[u8]) -> Self {
        let mut cursor = Cursor::new(body);
        let version = cursor.u8();
        let profile = cursor.u8();
        let suite_id = cursor.u16();
        let session_id = cursor.array::<SESSION_ID_LEN>();
        let epoch = cursor.u16();
        let initiator_identity = cursor.array::<IDENTITY_ID_LEN>();
        let responder_identity = cursor.array::<IDENTITY_ID_LEN>();
        let initiator_ephemeral_public = cursor.array::<X25519_PUBLIC_KEY_LEN>();
        let responder_ephemeral_public = cursor.array::<X25519_PUBLIC_KEY_LEN>();
        let initiator_nonce = cursor.array::<HANDSHAKE_NONCE_LEN>();
        let responder_nonce = cursor.array::<HANDSHAKE_NONCE_LEN>();
        let hello_issued_at = cursor.u64();
        let issued_at = cursor.u64();
        let endpoint_context_hash = cursor.array::<ENDPOINT_CONTEXT_HASH_LEN>();
        let signature = cursor.array::<ED25519_SIGNATURE_LEN>();
        let responder_confirmation = ConfirmationTag::from_slice(cursor.bytes(CONFIRMATION_LEN))
            .expect("fixed-size confirmation");
        debug_assert!(cursor.is_finished());
        Self {
            accept: Accept {
                version,
                profile,
                suite_id,
                session_id,
                epoch,
                initiator_identity,
                responder_identity,
                initiator_ephemeral_public,
                responder_ephemeral_public,
                initiator_nonce,
                responder_nonce,
                hello_issued_at,
                issued_at,
                endpoint_context_hash,
                signature,
            },
            responder_confirmation,
        }
    }
}

impl ConfirmFrame {
    /// Encode this key confirmation into a canonical handshake control frame.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = new_frame(ControlKind::Confirm);
        out.extend_from_slice(&self.session_id);
        out.extend_from_slice(&self.transcript_hash);
        out.extend_from_slice(self.initiator_confirmation.as_bytes());
        out
    }

    fn decode(body: &[u8]) -> Self {
        let mut cursor = Cursor::new(body);
        let session_id = cursor.array::<SESSION_ID_LEN>();
        let transcript_hash = cursor.array::<TRANSCRIPT_HASH_LEN>();
        let initiator_confirmation = ConfirmationTag::from_slice(cursor.bytes(CONFIRMATION_LEN))
            .expect("fixed-size confirmation");
        debug_assert!(cursor.is_finished());
        Self {
            session_id,
            transcript_hash,
            initiator_confirmation,
        }
    }
}

/// Decode one canonical handshake control frame.
pub fn decode_control(bytes: &[u8]) -> Result<ControlMessage, ControlCodecError> {
    let kind = parse_header(bytes)?;
    match kind {
        ControlKind::Hello => Hello::decode_control(bytes).map(ControlMessage::Hello),
        ControlKind::Accept => {
            let body = frame_body(bytes, ControlKind::Accept)?;
            Ok(ControlMessage::Accept(AcceptFrame::decode(body)))
        }
        ControlKind::Confirm => {
            let body = frame_body(bytes, ControlKind::Confirm)?;
            Ok(ControlMessage::Confirm(ConfirmFrame::decode(body)))
        }
        ControlKind::CookieChallenge => {
            let body = frame_body(bytes, ControlKind::CookieChallenge)?;
            Ok(ControlMessage::CookieChallenge(
                CookieChallengeFrame::decode(body)?,
            ))
        }
        ControlKind::HelloWithCookie => {
            let body = frame_body(bytes, ControlKind::HelloWithCookie)?;
            Ok(ControlMessage::HelloWithCookie(
                HelloWithCookieFrame::decode(body)?,
            ))
        }
    }
}

/// Return whether a datagram begins with the encrypted v2 data-packet kind.
pub fn is_data_packet(bytes: &[u8]) -> bool {
    bytes.first() == Some(&crate::DATA_PACKET_KIND)
}

/// Inputs bound by the experimental classic profile's endpoint context.
///
/// Slices are normalized by sorting and removing duplicates, so peers may
/// provide their candidate addresses in any order. Endpoint lists may be empty
/// for relay-only operation, but both virtual IP lists must contain at least
/// one address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassicEndpointContextInput<'a> {
    pub network_id: &'a [u8],
    pub initiator_public_key: &'a [u8],
    pub responder_public_key: &'a [u8],
    pub initiator_virtual_ips: &'a [IpAddr],
    pub responder_virtual_ips: &'a [IpAddr],
    pub initiator_endpoints: &'a [SocketAddr],
    pub responder_endpoints: &'a [SocketAddr],
}

/// Derive a canonical, order-independent classic endpoint context.
///
/// The SHA-256 input is domain separated and length-prefixed. It binds the
/// network, both Ed25519 public keys, both virtual IP sets, and both direct
/// endpoint sets. This context complements the identity signatures; it does
/// not replace identity verification or authenticate a UDP source address.
pub fn classic_endpoint_context(
    input: &ClassicEndpointContextInput<'_>,
) -> Result<[u8; ENDPOINT_CONTEXT_HASH_LEN], ControlCodecError> {
    if input.network_id.is_empty() {
        return Err(ControlCodecError::EmptyNetworkId);
    }
    if input.initiator_virtual_ips.is_empty() {
        return Err(ControlCodecError::MissingVirtualIps("initiator"));
    }
    if input.responder_virtual_ips.is_empty() {
        return Err(ControlCodecError::MissingVirtualIps("responder"));
    }
    validate_context_public_key(input.initiator_public_key)?;
    validate_context_public_key(input.responder_public_key)?;

    let initiator_ips = encode_ip_set(input.initiator_virtual_ips)?;
    let responder_ips = encode_ip_set(input.responder_virtual_ips)?;
    let initiator_endpoints = encode_endpoint_set(input.initiator_endpoints)?;
    let responder_endpoints = encode_endpoint_set(input.responder_endpoints)?;

    let mut hasher = Sha256::new();
    hash_context_field(&mut hasher, b"fuckipv6-v2 classic endpoint context v2")?;
    hash_context_field(&mut hasher, input.network_id)?;
    hash_context_field(&mut hasher, b"initiator")?;
    hash_context_field(&mut hasher, input.initiator_public_key)?;
    hash_context_field(&mut hasher, &initiator_ips)?;
    hash_context_field(&mut hasher, &initiator_endpoints)?;
    hash_context_field(&mut hasher, b"responder")?;
    hash_context_field(&mut hasher, input.responder_public_key)?;
    hash_context_field(&mut hasher, &responder_ips)?;
    hash_context_field(&mut hasher, &responder_endpoints)?;
    Ok(hasher.finalize().into())
}

fn validate_context_public_key(public_key: &[u8]) -> Result<(), ControlCodecError> {
    if public_key.len() != ED25519_PUBLIC_KEY_LEN {
        return Err(ControlCodecError::InvalidPublicKeyLength {
            expected: ED25519_PUBLIC_KEY_LEN,
        });
    }
    Ok(())
}

fn hash_context_field(hasher: &mut Sha256, bytes: &[u8]) -> Result<(), ControlCodecError> {
    let len = u16::try_from(bytes.len())
        .map_err(|_| ControlCodecError::ContextFieldTooLong("component"))?;
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
    Ok(())
}

fn encode_ip_set(ips: &[IpAddr]) -> Result<Vec<u8>, ControlCodecError> {
    let mut ips = ips.to_vec();
    ips.sort_unstable();
    ips.dedup();
    let mut encoded = Vec::with_capacity(ips.len() * 17);
    for ip in ips {
        match ip {
            IpAddr::V4(ip) => {
                encoded.push(4);
                encoded.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                encoded.push(6);
                encoded.extend_from_slice(&ip.octets());
            }
        }
    }
    if encoded.len() > u16::MAX as usize {
        return Err(ControlCodecError::ContextFieldTooLong("virtual IP set"));
    }
    Ok(encoded)
}

fn encode_endpoint_set(endpoints: &[SocketAddr]) -> Result<Vec<u8>, ControlCodecError> {
    let mut encoded_endpoints = endpoints
        .iter()
        .copied()
        .map(|endpoint| {
            let mut encoded = Vec::with_capacity(19);
            encoded.extend_from_slice(&endpoint.port().to_be_bytes());
            match endpoint.ip() {
                IpAddr::V4(ip) => {
                    encoded.push(4);
                    encoded.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    encoded.push(6);
                    encoded.extend_from_slice(&ip.octets());
                }
            }
            encoded
        })
        .collect::<Vec<_>>();
    encoded_endpoints.sort_unstable();
    encoded_endpoints.dedup();
    let encoded = encoded_endpoints.concat();
    if encoded.len() > u16::MAX as usize {
        return Err(ControlCodecError::ContextFieldTooLong("endpoint set"));
    }
    Ok(encoded)
}

fn new_frame(kind: ControlKind) -> Vec<u8> {
    let mut out = Vec::with_capacity(CONTROL_HEADER_LEN + kind.body_len());
    out.extend_from_slice(&CONTROL_MAGIC);
    out.push(PROTOCOL_VERSION);
    out.push(kind.wire_value());
    out.push(0);
    out.push(0);
    out.extend_from_slice(&(kind.body_len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

fn parse_header(bytes: &[u8]) -> Result<ControlKind, ControlCodecError> {
    if bytes.len() < CONTROL_HEADER_LEN {
        return Err(ControlCodecError::Truncated);
    }
    if bytes.len() > MAX_CONTROL_FRAME_LEN {
        return Err(ControlCodecError::Oversized {
            max: MAX_CONTROL_FRAME_LEN,
        });
    }
    if bytes[..4] != CONTROL_MAGIC {
        return Err(ControlCodecError::InvalidMagic);
    }
    if bytes[4] != PROTOCOL_VERSION {
        return Err(ControlCodecError::UnsupportedVersion {
            found: bytes[4],
            expected: PROTOCOL_VERSION,
        });
    }
    let kind = ControlKind::from_wire(bytes[5])?;
    if bytes[6] != 0 || bytes[7] != 0 || bytes[10] != 0 || bytes[11] != 0 {
        return Err(ControlCodecError::NonZeroReserved);
    }
    let declared = u16::from_be_bytes([bytes[8], bytes[9]]) as usize;
    if declared != kind.body_len() {
        return Err(ControlCodecError::InvalidBodyLength {
            declared,
            expected: kind.body_len(),
        });
    }
    let expected_len = CONTROL_HEADER_LEN + declared;
    if bytes.len() < expected_len {
        return Err(ControlCodecError::Truncated);
    }
    if bytes.len() > expected_len {
        return Err(ControlCodecError::TrailingBytes {
            trailing: bytes.len() - expected_len,
        });
    }
    Ok(kind)
}

fn frame_body(bytes: &[u8], expected: ControlKind) -> Result<&[u8], ControlCodecError> {
    let found = parse_header(bytes)?;
    if found != expected {
        return Err(ControlCodecError::UnknownKind(
            CONTROL_HEADER_LEN
                .checked_sub(6)
                .and_then(|_| bytes.get(5).copied())
                .unwrap_or(0),
        ));
    }
    Ok(&bytes[CONTROL_HEADER_LEN..])
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn bytes(&mut self, len: usize) -> &'a [u8] {
        let start = self.offset;
        let end = start + len;
        self.offset = end;
        &self.bytes[start..end]
    }

    fn array<const N: usize>(&mut self) -> [u8; N] {
        self.bytes(N).try_into().expect("canonical fixed-size body")
    }

    fn u8(&mut self) -> u8 {
        self.bytes(1)[0]
    }

    fn u16(&mut self) -> u16 {
        u16::from_be_bytes(self.array())
    }

    fn u64(&mut self) -> u64 {
        u64::from_be_bytes(self.array())
    }

    fn is_finished(&self) -> bool {
        self.offset == self.bytes.len()
    }
}
