//! Optional FIPS 203 ML-KEM-768 and FIPS 204 ML-DSA-65 primitive adapters.
//!
//! This module is compiled only with the `pq` feature. It provides strict,
//! fixed-size byte interfaces around the RustCrypto implementations and keeps
//! private material in zeroizing containers. The separate [`crate::hybrid`]
//! module builds X-Wing from these adapters. This module does not implement a
//! composite Ed25519 + ML-DSA identity, a post-quantum wire handshake, or any
//! control-channel messages.
//!
//! The upstream `ml-kem` and `ml-dsa` crates state that their implementations
//! have never been independently audited. These adapters therefore inherit that
//! limitation and must not be used to claim production security.

use getrandom::fill as fill_random;
use ml_dsa::{
    KeyExport as _, KeyInit as _, Keypair as _, MlDsa65, Signature as NativeMlDsaSignature,
    Signer as _, SigningKey, VerifyingKey,
};
use ml_kem::{
    Ciphertext as NativeMlKemCiphertext, Decapsulate as _, FromSeed as _, MlKem768, TryKeyInit as _,
};
use std::fmt;
use thiserror::Error;
use zeroize::Zeroizing;

/// Encoded ML-KEM-768 encapsulation (public) key length.
pub const ML_KEM_768_PUBLIC_KEY_LEN: usize = 1184;
/// Encoded ML-KEM-768 decapsulation seed length.
pub const ML_KEM_768_SECRET_KEY_LEN: usize = 64;
/// Encoded ML-KEM-768 ciphertext length.
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;
/// ML-KEM-768 shared-secret length.
pub const ML_KEM_768_SHARED_SECRET_LEN: usize = 32;
/// Encoded ML-DSA-65 signing seed length.
pub const ML_DSA_65_SECRET_KEY_LEN: usize = 32;
/// Encoded ML-DSA-65 verifying (public) key length.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
/// Encoded ML-DSA-65 signature length.
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

/// Error returned by the post-quantum primitive adapters.
#[derive(Debug, Error)]
pub enum PqError {
    /// An encoded value did not have its required fixed size.
    #[error("{item} must be exactly {expected} bytes, got {actual}")]
    InvalidLength {
        /// Name of the malformed value.
        item: &'static str,
        /// Required byte length.
        expected: usize,
        /// Supplied byte length.
        actual: usize,
    },
    /// The OS random number generator failed.
    #[error("secure random generation failed")]
    Random,
    /// An encoded ML-KEM-768 public key was rejected by the implementation.
    #[error("invalid ML-KEM-768 public key encoding")]
    InvalidKemPublicKey,
    /// The ML-DSA-65 implementation failed to produce a signature.
    #[error("ML-DSA-65 signing failed")]
    SigningFailed,
    /// An encoded ML-DSA-65 public key was rejected by the implementation.
    #[error("invalid ML-DSA-65 public key encoding")]
    InvalidDsaPublicKey,
    /// An encoded ML-DSA-65 signature was rejected.
    #[error("invalid ML-DSA-65 signature encoding")]
    InvalidDsaSignature,
    /// ML-DSA-65 signature verification failed.
    #[error("ML-DSA-65 signature verification failed")]
    SignatureVerificationFailed,
}

fn exact<const N: usize>(bytes: &[u8], item: &'static str) -> Result<[u8; N], PqError> {
    if bytes.len() != N {
        return Err(PqError::InvalidLength {
            item,
            expected: N,
            actual: bytes.len(),
        });
    }
    let mut output = [0u8; N];
    output.copy_from_slice(bytes);
    Ok(output)
}

/// An ML-KEM-768 public key in canonical FIPS 203 encoding.
#[derive(Clone, PartialEq, Eq)]
pub struct MlKem768PublicKey {
    key: ml_kem::EncapsulationKey<MlKem768>,
}

impl MlKem768PublicKey {
    /// Decode an exact 1184-byte ML-KEM-768 public key.
    pub fn decode(bytes: &[u8]) -> Result<Self, PqError> {
        exact::<ML_KEM_768_PUBLIC_KEY_LEN>(bytes, "ML-KEM-768 public key")?;
        let key = ml_kem::EncapsulationKey::<MlKem768>::new_from_slice(bytes)
            .map_err(|_| PqError::InvalidKemPublicKey)?;
        Ok(Self { key })
    }

    /// Encode this public key in its exact FIPS 203 representation.
    pub fn encode(&self) -> [u8; ML_KEM_768_PUBLIC_KEY_LEN] {
        let bytes = self.key.to_bytes();
        exact(bytes.as_slice(), "ML-KEM-768 public key")
            .expect("fixed-size public key encoding changed")
    }

    /// Generate a fresh shared secret and encapsulation ciphertext.
    ///
    /// The random 32-byte encapsulation message is held in a zeroizing buffer.
    pub fn encapsulate(&self) -> Result<(MlKem768Ciphertext, MlKem768SharedSecret), PqError> {
        let mut message = Zeroizing::new([0u8; 32]);
        fill_random(message.as_mut_slice()).map_err(|_| PqError::Random)?;
        Ok(self.encapsulate_with_message(&message))
    }

    pub(crate) fn encapsulate_with_message(
        &self,
        message: &[u8; 32],
    ) -> (MlKem768Ciphertext, MlKem768SharedSecret) {
        let message = ml_kem::B32::from(*message);
        let (ciphertext, shared_secret) = self.key.encapsulate_deterministic(&message);
        (
            MlKem768Ciphertext {
                bytes: exact(ciphertext.as_slice(), "ML-KEM-768 ciphertext")
                    .expect("fixed-size ciphertext encoding changed"),
            },
            MlKem768SharedSecret::from_native(shared_secret.as_slice()),
        )
    }
}

impl fmt::Debug for MlKem768PublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MlKem768PublicKey(..)")
    }
}

/// An ML-KEM-768 decapsulation key represented by its 64-byte FIPS 203 seed.
///
/// The upstream implementation expands this seed internally and zeroizes both
/// the stored seed and expanded key material on drop.
pub struct MlKem768SecretKey {
    key: ml_kem::DecapsulationKey<MlKem768>,
}

impl MlKem768SecretKey {
    /// Decode an exact 64-byte ML-KEM-768 decapsulation seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self, PqError> {
        exact::<ML_KEM_768_SECRET_KEY_LEN>(seed, "ML-KEM-768 decapsulation seed")?;
        let seed = ml_kem::Seed::try_from(seed).map_err(|_| PqError::InvalidLength {
            item: "ML-KEM-768 decapsulation seed",
            expected: ML_KEM_768_SECRET_KEY_LEN,
            actual: seed.len(),
        })?;
        let (key, _) = MlKem768::from_seed(&seed);
        Ok(Self { key })
    }

    /// Generate a fresh ML-KEM-768 keypair using the OS random number generator.
    pub fn generate() -> Result<(Self, MlKem768PublicKey), PqError> {
        let mut seed = Zeroizing::new([0u8; ML_KEM_768_SECRET_KEY_LEN]);
        fill_random(seed.as_mut_slice()).map_err(|_| PqError::Random)?;
        Self::from_seed_value(seed.as_slice())
    }

    fn from_seed_value(seed: &[u8]) -> Result<(Self, MlKem768PublicKey), PqError> {
        let secret_key = Self::from_seed(seed)?;
        let public_key = MlKem768PublicKey {
            key: secret_key.key.encapsulation_key().clone(),
        };
        Ok((secret_key, public_key))
    }

    /// Return the corresponding ML-KEM-768 encapsulation key.
    pub(crate) fn encapsulation_key(&self) -> MlKem768PublicKey {
        MlKem768PublicKey {
            key: self.key.encapsulation_key().clone(),
        }
    }

    /// Export a zeroizing copy of the 64-byte decapsulation seed.
    pub fn to_seed(&self) -> Zeroizing<[u8; ML_KEM_768_SECRET_KEY_LEN]> {
        let seed = self
            .key
            .to_seed()
            .expect("secret key is always initialized from a seed");
        Zeroizing::new(
            exact(seed.as_slice(), "ML-KEM-768 decapsulation seed")
                .expect("fixed-size seed encoding changed"),
        )
    }

    /// Decapsulate a fixed-size ML-KEM-768 ciphertext.
    ///
    /// ML-KEM uses implicit rejection for malformed or modified ciphertexts, so
    /// this operation always returns a shared secret. Callers must authenticate
    /// the handshake transcript to detect a substituted ciphertext.
    pub fn decapsulate(&self, ciphertext: &MlKem768Ciphertext) -> MlKem768SharedSecret {
        let ciphertext = NativeMlKemCiphertext::<MlKem768>::try_from(ciphertext.bytes.as_slice())
            .expect("ciphertext length was validated at construction");
        let shared_secret = self.key.decapsulate(&ciphertext);
        MlKem768SharedSecret::from_native(shared_secret.as_slice())
    }
}

impl fmt::Debug for MlKem768SecretKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MlKem768SecretKey(<redacted>)")
    }
}

/// An ML-KEM-768 ciphertext in canonical FIPS 203 encoding.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MlKem768Ciphertext {
    bytes: [u8; ML_KEM_768_CIPHERTEXT_LEN],
}

impl MlKem768Ciphertext {
    /// Decode an exact 1088-byte ML-KEM-768 ciphertext.
    pub fn decode(bytes: &[u8]) -> Result<Self, PqError> {
        Ok(Self {
            bytes: exact(bytes, "ML-KEM-768 ciphertext")?,
        })
    }

    /// Encode this ciphertext in its exact FIPS 203 representation.
    pub const fn encode(self) -> [u8; ML_KEM_768_CIPHERTEXT_LEN] {
        self.bytes
    }
}

impl fmt::Debug for MlKem768Ciphertext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("MlKem768Ciphertext")
            .field(&self.bytes.len())
            .finish()
    }
}

/// A zeroizing ML-KEM-768 shared secret.
pub struct MlKem768SharedSecret {
    bytes: Zeroizing<[u8; ML_KEM_768_SHARED_SECRET_LEN]>,
}

impl MlKem768SharedSecret {
    fn from_native(bytes: &[u8]) -> Self {
        Self {
            bytes: Zeroizing::new(
                exact(bytes, "ML-KEM-768 shared secret").expect("fixed-size KEM output changed"),
            ),
        }
    }

    /// Borrow the raw shared secret for domain-separated key derivation.
    pub fn expose_secret(&self) -> &[u8; ML_KEM_768_SHARED_SECRET_LEN] {
        &self.bytes
    }
}

impl fmt::Debug for MlKem768SharedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MlKem768SharedSecret(<redacted>)")
    }
}

/// An ML-DSA-65 verifying (public) key in canonical FIPS 204 encoding.
#[derive(Clone)]
pub struct MlDsa65VerifyingKey {
    key: VerifyingKey<MlDsa65>,
}

impl PartialEq for MlDsa65VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.encode() == other.encode()
    }
}

impl Eq for MlDsa65VerifyingKey {}

impl MlDsa65VerifyingKey {
    /// Decode an exact 1952-byte ML-DSA-65 verifying key.
    pub fn decode(bytes: &[u8]) -> Result<Self, PqError> {
        exact::<ML_DSA_65_PUBLIC_KEY_LEN>(bytes, "ML-DSA-65 verifying key")?;
        let key = VerifyingKey::<MlDsa65>::new_from_slice(bytes)
            .map_err(|_| PqError::InvalidDsaPublicKey)?;
        Ok(Self { key })
    }

    /// Encode this verifying key in its exact FIPS 204 representation.
    pub fn encode(&self) -> [u8; ML_DSA_65_PUBLIC_KEY_LEN] {
        let bytes = self.key.to_bytes();
        exact(bytes.as_slice(), "ML-DSA-65 verifying key")
            .expect("fixed-size verifying key encoding changed")
    }

    /// Verify one ML-DSA-65 signature over an application message.
    ///
    /// This adapter deliberately uses ML-DSA's empty-context form. Protocol
    /// callers must put all domain separation into `message`.
    pub fn verify(&self, message: &[u8], signature: &MlDsa65Signature) -> Result<(), PqError> {
        let signature = NativeMlDsaSignature::<MlDsa65>::try_from(signature.bytes.as_slice())
            .map_err(|_| PqError::InvalidDsaSignature)?;
        ml_dsa::Verifier::verify(&self.key, message, &signature)
            .map_err(|_| PqError::SignatureVerificationFailed)
    }
}

impl fmt::Debug for MlDsa65VerifyingKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MlDsa65VerifyingKey(..)")
    }
}

/// An ML-DSA-65 signing key represented by its 32-byte FIPS 204 seed.
///
/// The upstream implementation stores expanded secret components and zeroizes
/// them together with the seed on drop.
pub struct MlDsa65SigningKey {
    key: SigningKey<MlDsa65>,
}

impl MlDsa65SigningKey {
    /// Decode an exact 32-byte ML-DSA-65 signing seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self, PqError> {
        exact::<ML_DSA_65_SECRET_KEY_LEN>(seed, "ML-DSA-65 signing seed")?;
        let seed = ml_dsa::Seed::try_from(seed).map_err(|_| PqError::InvalidLength {
            item: "ML-DSA-65 signing seed",
            expected: ML_DSA_65_SECRET_KEY_LEN,
            actual: seed.len(),
        })?;
        Ok(Self {
            key: SigningKey::<MlDsa65>::from_seed(&seed),
        })
    }

    /// Generate a fresh ML-DSA-65 keypair using the OS random number generator.
    pub fn generate() -> Result<(Self, MlDsa65VerifyingKey), PqError> {
        let mut seed = Zeroizing::new([0u8; ML_DSA_65_SECRET_KEY_LEN]);
        fill_random(seed.as_mut_slice()).map_err(|_| PqError::Random)?;
        Self::from_seed_value(seed.as_slice())
    }

    fn from_seed_value(seed: &[u8]) -> Result<(Self, MlDsa65VerifyingKey), PqError> {
        let signing_key = Self::from_seed(seed)?;
        let verifying_key = MlDsa65VerifyingKey {
            key: signing_key.key.verifying_key(),
        };
        Ok((signing_key, verifying_key))
    }

    /// Export a zeroizing copy of the 32-byte signing seed.
    pub fn to_seed(&self) -> Zeroizing<[u8; ML_DSA_65_SECRET_KEY_LEN]> {
        let seed = self.key.to_seed();
        Zeroizing::new(
            exact(seed.as_slice(), "ML-DSA-65 signing seed")
                .expect("fixed-size seed encoding changed"),
        )
    }

    /// Return the corresponding verifying key.
    pub fn verifying_key(&self) -> MlDsa65VerifyingKey {
        MlDsa65VerifyingKey {
            key: self.key.verifying_key(),
        }
    }

    /// Produce a deterministic ML-DSA-65 signature over `message`.
    ///
    /// The caller is responsible for domain-separating `message`.
    pub fn sign(&self, message: &[u8]) -> Result<MlDsa65Signature, PqError> {
        let signature = self
            .key
            .try_sign(message)
            .map_err(|_| PqError::SigningFailed)?;
        Ok(MlDsa65Signature {
            bytes: exact(signature.encode().as_slice(), "ML-DSA-65 signature")
                .expect("fixed-size signature encoding changed"),
        })
    }
}

impl fmt::Debug for MlDsa65SigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MlDsa65SigningKey(<redacted>)")
    }
}

/// An ML-DSA-65 signature in canonical FIPS 204 encoding.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MlDsa65Signature {
    bytes: [u8; ML_DSA_65_SIGNATURE_LEN],
}

impl MlDsa65Signature {
    /// Decode an exact 3309-byte ML-DSA-65 signature.
    pub fn decode(bytes: &[u8]) -> Result<Self, PqError> {
        exact::<ML_DSA_65_SIGNATURE_LEN>(bytes, "ML-DSA-65 signature")?;
        NativeMlDsaSignature::<MlDsa65>::try_from(bytes)
            .map_err(|_| PqError::InvalidDsaSignature)?;
        Ok(Self {
            bytes: exact(bytes, "ML-DSA-65 signature")?,
        })
    }

    /// Encode this signature in its exact FIPS 204 representation.
    pub const fn encode(self) -> [u8; ML_DSA_65_SIGNATURE_LEN] {
        self.bytes
    }
}

impl fmt::Debug for MlDsa65Signature {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("MlDsa65Signature")
            .field(&self.bytes.len())
            .finish()
    }
}
