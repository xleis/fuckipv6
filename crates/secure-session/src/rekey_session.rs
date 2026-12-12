//! Atomic bridge between the online rekey state machine and data ciphers.
//!
//! [`RekeySession`] owns both the active [`EpochSession`] and its
//! [`RekeyStateMachine`], so callers cannot advance one without the other. New
//! ciphers are validated against the negotiated SID, suite, epoch and direction
//! pair before they can be installed. The responder stages keys during
//! `REKEY_ACCEPT` and installs them only after a valid `REKEY_CONFIRM`; the
//! initiator installs them only after validating the responder's ACCEPT
//! confirmation. Installation uses [`EpochSession::rotate`], retaining the old
//! receive epoch for the bounded in-flight grace period.

use crate::rekey::{
    RekeyAccept, RekeyCompletion, RekeyConfirm, RekeyError, RekeyInit, RekeyNonce, RekeyPhase,
    RekeyStateMachine,
};
use crate::{
    BatchOpenResult, DataCipherSuite, EpochSession, ReceiveCipher, RekeyMargins, SendCipher,
    SessionError, SESSION_ID_LEN,
};
use std::time::Instant;
use thiserror::Error;

struct PreparedEpoch {
    new_epoch: u16,
    new_session_id: [u8; SESSION_ID_LEN],
    send: SendCipher,
    receive: ReceiveCipher,
}

impl PreparedEpoch {
    fn new(
        session: &EpochSession,
        new_epoch: u16,
        new_session_id: [u8; SESSION_ID_LEN],
        send: SendCipher,
        receive: ReceiveCipher,
    ) -> Result<Self, RekeySessionError> {
        if send.session_id() != new_session_id
            || receive.session_id() != new_session_id
            || send.epoch() != new_epoch
            || receive.epoch() != new_epoch
        {
            return Err(RekeySessionError::MaterialMismatch);
        }
        session.validate_rotation(&send, &receive)?;
        Ok(Self {
            new_epoch,
            new_session_id,
            send,
            receive,
        })
    }

    fn matches(&self, new_epoch: u16, new_session_id: [u8; SESSION_ID_LEN]) -> bool {
        self.new_epoch == new_epoch && self.new_session_id == new_session_id
    }
}

/// Errors returned by the combined rekey and data-epoch state machine.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum RekeySessionError {
    /// The authenticated rekey state machine rejected the transition.
    #[error("rekey state machine rejected the transition: {0}")]
    State(#[from] RekeyError),
    /// The proposed data ciphers are inconsistent, change the active suite, or
    /// roll back the epoch.
    #[error("rekey data epoch is invalid: {0}")]
    Session(#[from] SessionError),
    /// Ciphers do not match the SID or epoch bound by the rekey message.
    #[error("rekey ciphers do not match the negotiated SID and epoch")]
    MaterialMismatch,
    /// The state machine expects staged epoch material that is not available.
    #[error("rekey epoch material is unavailable")]
    MissingMaterial,
    /// An internal transition failed after the state machine advanced.
    #[error("rekey state and data epoch diverged; session is unusable")]
    Desynchronized,
}

/// Authenticated responder material used to accept a peer rekey proposal.
///
/// The digest and confirmation fields must already be verified by the caller.
/// `send` and `receive` are staged until the matching `REKEY_CONFIRM` arrives.
pub struct RekeyAcceptOffer {
    pub init: RekeyInit,
    pub responder_nonce: RekeyNonce,
    pub transcript_hash: crate::rekey::RekeyDigest,
    pub responder_confirmation: crate::rekey::RekeyDigest,
    pub expected_initiator_confirmation: crate::rekey::RekeyDigest,
    pub new_send: SendCipher,
    pub new_receive: ReceiveCipher,
}

/// An authenticated data session with atomic online rekeying.
///
/// The caller remains responsible for authenticating control messages and
/// deriving the directionally correct data ciphers before passing them here.
/// Rekey metadata alone never changes the active data epoch.
pub struct RekeySession {
    session: EpochSession,
    rekey: RekeyStateMachine,
    prepared: Option<PreparedEpoch>,
    poisoned: bool,
}

impl RekeySession {
    /// Create an idle rekey controller for an authenticated active epoch.
    pub fn new(session: EpochSession) -> Self {
        let rekey = RekeyStateMachine::new(session.epoch(), session.session_id());
        Self {
            session,
            rekey,
            prepared: None,
            poisoned: false,
        }
    }

    /// Active session identifier.
    pub const fn session_id(&self) -> [u8; SESSION_ID_LEN] {
        self.session.session_id()
    }

    /// Active data epoch.
    pub const fn epoch(&self) -> u16 {
        self.session.epoch()
    }

    /// Negotiated data-cipher suite for the active epoch.
    pub const fn suite(&self) -> DataCipherSuite {
        self.session.suite()
    }

    /// Observable rekey phase.
    pub const fn phase(&self) -> RekeyPhase {
        self.rekey.phase()
    }

    /// Whether a rekey transaction currently consumes the half-open budget.
    pub const fn is_half_open(&self) -> bool {
        self.rekey.is_half_open()
    }

    /// Whether the active epoch must be replaced before more data is sent.
    pub fn rekey_required(&self, now: Instant) -> bool {
        self.poisoned || self.session.rekey_required(now)
    }

    /// Whether the active epoch is within a configured pre-expiry safety margin.
    pub fn rekey_due(&self, now: Instant, margins: RekeyMargins) -> bool {
        self.poisoned || self.session.rekey_due(now, margins)
    }

    /// Encrypt a packet under the active epoch.
    pub fn seal(
        &mut self,
        plaintext: &[u8],
        packet: &mut [u8],
        now: Instant,
    ) -> Result<usize, SessionError> {
        if self.poisoned {
            return Err(SessionError::InvalidEpochState);
        }
        self.session.seal(plaintext, packet, now)
    }

    /// Encrypt a packet whose plaintext already occupies the payload region.
    ///
    /// The caller must reserve the fixed data header before the plaintext and
    /// authentication tag space after it. This path does not copy plaintext or
    /// allocate a ciphertext buffer.
    pub fn seal_in_place(
        &mut self,
        packet: &mut [u8],
        plaintext_len: usize,
        now: Instant,
    ) -> Result<usize, SessionError> {
        if self.poisoned {
            return Err(SessionError::InvalidEpochState);
        }
        self.session.seal_in_place(packet, plaintext_len, now)
    }

    pub(crate) fn reserve_in_place_batch<'a>(
        &mut self,
        packets: &[&mut [u8]],
        plaintext_lens: &'a [usize],
        now: Instant,
    ) -> Result<(crate::ReservedSendBatch<'a>, u64), SessionError> {
        if self.poisoned {
            return Err(SessionError::InvalidEpochState);
        }
        self.session
            .reserve_in_place_batch(packets, plaintext_lens, now)
    }

    /// Encrypt a batch whose plaintexts already occupy their packet buffers.
    pub fn seal_batch_in_place(
        &mut self,
        packets: &mut [&mut [u8]],
        plaintext_lens: &[usize],
        now: Instant,
    ) -> Result<usize, SessionError> {
        if self.poisoned {
            return Err(SessionError::InvalidEpochState);
        }
        self.session
            .seal_batch_in_place(packets, plaintext_lens, now)
    }

    /// Authenticate and decrypt a packet under the active or retained epoch.
    pub fn open_in_place<'a>(
        &mut self,
        packet: &'a mut [u8],
        now: Instant,
    ) -> Result<&'a mut [u8], SessionError> {
        if self.poisoned {
            return Err(SessionError::InvalidEpochState);
        }
        self.session.open_in_place(packet, now)
    }

    /// Authenticate a batch that belongs entirely to the active epoch.
    ///
    /// Staged rekey material is intentionally excluded here. The shared client
    /// runtime first groups packets by epoch and uses its existing serial path
    /// for staged or retained generations.
    pub fn open_independent_batch_in_place(
        &mut self,
        packets: &mut [&mut [u8]],
        now: Instant,
    ) -> Result<usize, SessionError> {
        if self.poisoned {
            return Err(SessionError::InvalidEpochState);
        }
        self.session.open_independent_batch_in_place(packets, now)
    }

    /// Authenticate an independent-buffer batch with one result per packet.
    ///
    /// A poisoned rekey state fails the whole operation before touching packet
    /// buffers. Otherwise each packet is routed to the active or a retained
    /// epoch independently and its replay state is updated only on success.
    pub fn open_independent_batch_per_packet_in_place(
        &mut self,
        packets: &mut [&mut [u8]],
        now: Instant,
    ) -> Result<Vec<BatchOpenResult>, SessionError> {
        if self.poisoned {
            return Err(SessionError::InvalidEpochState);
        }
        Ok(self
            .session
            .open_independent_batch_per_packet_in_place(packets, now))
    }

    /// Start a locally initiated rekey transaction.
    pub fn initiate(
        &mut self,
        new_epoch: u16,
        new_session_id: [u8; SESSION_ID_LEN],
        initiator_nonce: RekeyNonce,
        now: Instant,
    ) -> Result<RekeyInit, RekeySessionError> {
        self.ensure_healthy()?;
        self.expire(now);
        self.rekey
            .initiate(new_epoch, new_session_id, initiator_nonce, now)
            .map_err(Into::into)
    }

    /// Accept a peer proposal and stage, but do not install, the new epoch keys.
    pub fn accept_peer_init(
        &mut self,
        offer: RekeyAcceptOffer,
        now: Instant,
    ) -> Result<RekeyAccept, RekeySessionError> {
        self.ensure_healthy()?;
        self.expire(now);
        if self.rekey.phase() != RekeyPhase::Idle {
            return self
                .rekey
                .accept_init(
                    &offer.init,
                    offer.responder_nonce,
                    offer.transcript_hash,
                    offer.responder_confirmation,
                    offer.expected_initiator_confirmation,
                    now,
                )
                .map_err(Into::into);
        }

        let prepared = PreparedEpoch::new(
            &self.session,
            offer.init.new_epoch,
            offer.init.new_session_id,
            offer.new_send,
            offer.new_receive,
        )?;
        let accept = self.rekey.accept_init(
            &offer.init,
            offer.responder_nonce,
            offer.transcript_hash,
            offer.responder_confirmation,
            offer.expected_initiator_confirmation,
            now,
        )?;
        self.prepared = Some(prepared);
        Ok(accept)
    }

    /// Validate the responder confirmation and atomically install the initiator epoch.
    ///
    /// Repeating the exact ACCEPT after installation is idempotent; the newly
    /// supplied ciphers are discarded without replacing the active epoch.
    pub fn handle_accept(
        &mut self,
        accept: &RekeyAccept,
        initiator_confirmation: crate::rekey::RekeyDigest,
        new_send: SendCipher,
        new_receive: ReceiveCipher,
        now: Instant,
    ) -> Result<RekeyConfirm, RekeySessionError> {
        self.ensure_healthy()?;
        self.expire(now);
        if self.rekey.phase() != RekeyPhase::AwaitingAccept {
            return self
                .rekey
                .handle_accept(accept, initiator_confirmation, now)
                .map_err(Into::into);
        }

        let prepared = PreparedEpoch::new(
            &self.session,
            accept.init.new_epoch,
            accept.init.new_session_id,
            new_send,
            new_receive,
        )?;
        let confirm = self
            .rekey
            .handle_accept(accept, initiator_confirmation, now)?;
        self.install(prepared, now)?;
        Ok(confirm)
    }

    /// Activate the responder epoch after the initiator confirmation is verified.
    pub fn handle_confirm(
        &mut self,
        confirm: &RekeyConfirm,
        now: Instant,
    ) -> Result<RekeyCompletion, RekeySessionError> {
        self.ensure_healthy()?;
        self.expire(now);
        if self.rekey.phase() != RekeyPhase::AwaitingConfirm {
            return self.rekey.handle_confirm(confirm, now).map_err(Into::into);
        }

        let prepared = self
            .prepared
            .take()
            .ok_or(RekeySessionError::MissingMaterial)?;
        if !prepared.matches(
            confirm.accept.init.new_epoch,
            confirm.accept.init.new_session_id,
        ) {
            self.prepared = Some(prepared);
            return Err(RekeySessionError::MaterialMismatch);
        }
        if let Err(error) = self
            .session
            .validate_rotation(&prepared.send, &prepared.receive)
        {
            self.prepared = Some(prepared);
            return Err(error.into());
        }

        let completion = match self.rekey.handle_confirm(confirm, now) {
            Ok(completion) => completion,
            Err(error) => {
                self.prepared = Some(prepared);
                return Err(error.into());
            }
        };
        self.install(prepared, now)?;
        Ok(completion)
    }

    /// Expire a half-open transaction, discard staged keys, and prune retired
    /// receive ciphers whose grace deadline has passed.
    pub fn expire(&mut self, now: Instant) -> bool {
        self.session.prune_retired_receive(now);
        let expired = self.rekey.expire(now);
        if expired {
            self.prepared = None;
        }
        expired
    }

    fn install(&mut self, prepared: PreparedEpoch, now: Instant) -> Result<(), RekeySessionError> {
        if let Err(error) = self.session.rotate(prepared.send, prepared.receive, now) {
            self.poisoned = true;
            return Err(error.into());
        }
        Ok(())
    }

    fn ensure_healthy(&self) -> Result<(), RekeySessionError> {
        if self.poisoned {
            Err(RekeySessionError::Desynchronized)
        } else {
            Ok(())
        }
    }
}
