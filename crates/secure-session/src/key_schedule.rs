//! HKDF-SHA-512 key schedule for the v2 classic handshake profile.
//!
//! The schedule consumes a successful [`EstablishedHandshake`], including its
//! X25519 shared secret and post-signature transcript hash. It derives four
//! independent 256-bit values: one data key per direction and one key-
//! confirmation key per direction. All labels and context fields are length
//! prefixed with the same canonical encoding used by the handshake.
//!
//! Confirmation values are computed and verified by the adjacent
//! [`crate::confirmation`] module. Callers must not activate the derived data
//! keys until the required directional confirmations have been verified.

use crate::handshake::{EstablishedHandshake, HandshakeIdentity};
use crate::transcript::TranscriptHash;
use crate::{Direction, SESSION_ID_LEN};
use hkdf::Hkdf;
use sha2::{Digest, Sha512};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// 256-bit key length for both data and confirmation keys.
pub const SESSION_KEY_LEN: usize = 32;
/// Domain used to construct the HKDF-Extract salt.
pub const EXTRACT_SALT_DOMAIN: &[u8] = b"fuckipv6-v2 extract";
/// HKDF info label for initiator-to-responder data.
pub const I2R_DATA_KEY_LABEL: &[u8] = b"fuckipv6-v2 i2r key";
/// HKDF info label for responder-to-initiator data.
pub const R2I_DATA_KEY_LABEL: &[u8] = b"fuckipv6-v2 r2i key";
/// HKDF info label for the initiator's confirmation key.
pub const INITIATOR_CONFIRM_KEY_LABEL: &[u8] = b"fuckipv6-v2 confirm i";
/// HKDF info label for the responder's confirmation key.
pub const RESPONDER_CONFIRM_KEY_LABEL: &[u8] = b"fuckipv6-v2 confirm r";

/// Four independent directional keys derived from one handshake.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionKeys {
    initiator_to_responder: [u8; SESSION_KEY_LEN],
    responder_to_initiator: [u8; SESSION_KEY_LEN],
    initiator_confirmation: [u8; SESSION_KEY_LEN],
    responder_confirmation: [u8; SESSION_KEY_LEN],
}

impl SessionKeys {
    /// Data key used by Initiator to encrypt and Responder to decrypt.
    pub fn data_key(&self, direction: Direction) -> &[u8; SESSION_KEY_LEN] {
        match direction {
            Direction::InitiatorToResponder => &self.initiator_to_responder,
            Direction::ResponderToInitiator => &self.responder_to_initiator,
        }
    }

    /// Confirmation key owned by the Initiator.
    pub fn initiator_confirmation_key(&self) -> &[u8; SESSION_KEY_LEN] {
        &self.initiator_confirmation
    }

    /// Confirmation key owned by the Responder.
    pub fn responder_confirmation_key(&self) -> &[u8; SESSION_KEY_LEN] {
        &self.responder_confirmation
    }

    /// Explicitly erase all four derived keys.
    pub fn erase(&mut self) {
        self.zeroize();
    }
}

/// Session identity together with its zeroizing directional key material.
pub struct DerivedSession {
    pub identity: HandshakeIdentity,
    pub keys: SessionKeys,
}

/// Derive the classic profile's directional keys from a completed handshake.
///
/// `psk` is an optional 32-byte high-entropy pre-shared key. A copied PSK is
/// placed in a zeroizing buffer immediately and is not retained by the result.
/// The input [`EstablishedHandshake`] is consumed so its shared secret is
/// erased after HKDF-Extract.
pub fn derive_session_keys(
    established: EstablishedHandshake,
    psk: Option<&[u8; SESSION_KEY_LEN]>,
) -> Result<DerivedSession, KeyScheduleError> {
    let identity = established.identity;
    let transcript_hash = established.key_schedule_hash;
    let shared_secret = established.into_shared_secret();
    let keys = derive_from_parts(shared_secret, transcript_hash, identity, psk)?;
    Ok(DerivedSession { identity, keys })
}

pub(crate) fn derive_from_parts(
    shared_secret: Zeroizing<[u8; 32]>,
    transcript_hash: TranscriptHash,
    identity: HandshakeIdentity,
    psk: Option<&[u8; SESSION_KEY_LEN]>,
) -> Result<SessionKeys, KeyScheduleError> {
    let mut psk_buffer = Zeroizing::new([0u8; SESSION_KEY_LEN]);
    let psk_mode = match psk {
        Some(psk) => {
            psk_buffer.copy_from_slice(psk);
            1u8
        }
        None => 0u8,
    };
    let psk_mode = [psk_mode];

    let salt = Sha512::digest(canonical_bytes(EXTRACT_SALT_DOMAIN, &[&transcript_hash]));

    let mut ikm = Zeroizing::new(Vec::with_capacity(2 + 1 + 2 + 32 + 2 + 32));
    push_field(&mut ikm, &psk_mode);
    push_field(&mut ikm, &*psk_buffer);
    push_field(&mut ikm, &*shared_secret);

    let (mut prk_output, hkdf) = Hkdf::<Sha512>::extract(Some(&salt), &ikm);
    let mut prk = Zeroizing::new([0u8; 64]);
    prk.copy_from_slice(&prk_output);
    prk_output.zeroize();

    let initiator_to_responder = expand_key(
        &hkdf,
        I2R_DATA_KEY_LABEL,
        identity.session_id,
        identity.epoch,
    )?;
    let responder_to_initiator = expand_key(
        &hkdf,
        R2I_DATA_KEY_LABEL,
        identity.session_id,
        identity.epoch,
    )?;
    let initiator_confirmation = expand_key(
        &hkdf,
        INITIATOR_CONFIRM_KEY_LABEL,
        identity.session_id,
        identity.epoch,
    )?;
    let responder_confirmation = expand_key(
        &hkdf,
        RESPONDER_CONFIRM_KEY_LABEL,
        identity.session_id,
        identity.epoch,
    )?;

    // Keep the PRK and all intermediate secret copies alive until every expand
    // operation has completed, then explicitly erase them.
    prk.zeroize();
    ikm.zeroize();
    psk_buffer.zeroize();

    Ok(SessionKeys {
        initiator_to_responder,
        responder_to_initiator,
        initiator_confirmation,
        responder_confirmation,
    })
}

fn expand_key(
    hkdf: &Hkdf<Sha512>,
    label: &[u8],
    session_id: [u8; SESSION_ID_LEN],
    epoch: u16,
) -> Result<[u8; SESSION_KEY_LEN], KeyScheduleError> {
    let epoch = epoch.to_be_bytes();
    let info = canonical_bytes(label, &[&session_id, &epoch]);
    let mut output = Zeroizing::new([0u8; SESSION_KEY_LEN]);
    hkdf.expand(&info, &mut *output)
        .map_err(|_| KeyScheduleError::HkdfExpand)?;
    Ok(*output)
}

fn canonical_bytes(domain: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    push_field(&mut out, domain);
    for field in fields {
        push_field(&mut out, field);
    }
    out
}

fn push_field(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}

/// Errors returned while deriving session keys.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum KeyScheduleError {
    #[error("HKDF-SHA-512 expand failed for a fixed 32-byte output")]
    HkdfExpand,
}
