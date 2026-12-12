//! Owner-only authentication bootstrap.
//!
//! The bootstrap code is never persisted in plaintext. Local and verified
//! public HTTPS channels use distinct origins. Setup state stays in memory
//! until the owner record is atomically committed.

pub(crate) mod audit;
#[path = "password_recovery.rs"]
pub(crate) mod recovery;
pub(crate) mod rotation;
pub(crate) mod service;
pub(crate) mod store;
pub(crate) mod webauthn;
