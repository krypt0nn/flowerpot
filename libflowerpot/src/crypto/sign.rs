// SPDX-License-Identifier: GPL-3.0-or-later
//
// libflowerpot
// Copyright (C) 2025 - 2026  Nikita Podvirnyi <krypt0nn@vk.ru>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

use sqisign_rs::{generate, Level3, PublicKey};
use rand_chacha::rand_core::{CryptoRng, SeedableRng};

use super::base64;
use super::hash::Hash;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SignatureError {
    #[error("signature is invalid")]
    InvalidSignature,

    #[error("signature or key bytes are malformed")]
    MalformedInput,

    #[error("signature or key has invalid bytes length")]
    InvalidLength,

    #[error("signature creation failed")]
    InternalError,

    #[error("failed to obtain system entropy")]
    Entropy
}

impl From<sqisign_rs::Error> for SignatureError {
    #[inline]
    fn from(err: sqisign_rs::Error) -> Self {
        match err {
            sqisign_rs::Error::InvalidSignature => Self::InvalidSignature,
            sqisign_rs::Error::MalformedInput => Self::MalformedInput,
            sqisign_rs::Error::InvalidLength => Self::InvalidLength,
            sqisign_rs::Error::InternalError => Self::InternalError
        }
    }
}

/// Adapter implementing the `rand_core` version `sqisign-rs` is built against
/// over the `rand_core` version used by this library.
struct RngAdapter<'rng, R>(&'rng mut R);

impl<R: CryptoRng> rand_core_v6::RngCore for RngAdapter<'_, R> {
    #[inline]
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }

    #[inline]
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest);
    }

    #[inline]
    fn try_fill_bytes(
        &mut self,
        dest: &mut [u8]
    ) -> Result<(), rand_core_v6::Error> {
        self.0.fill_bytes(dest);

        Ok(())
    }
}

impl<R: CryptoRng> rand_core_v6::CryptoRng for RngAdapter<'_, R> {}

/// Signature signing key.
pub struct SigningKey(sqisign_rs::SigningKey<Level3>);

impl SigningKey {
    /// Bytes length of the signature signing key.
    pub const SIZE: usize = 417;

    /// Generate new random signature signing key using provided RNG.
    pub fn from_rng(rng: &mut impl CryptoRng) -> Self {
        let (_, signing_key) = generate::<Level3>(&mut RngAdapter(rng));

        Self(signing_key)
    }

    /// Generate new random signature signing key using system RNG. Return error
    /// if failed to seed PRNG with system-provided entropy.
    pub fn random() -> Result<Self, getrandom::Error> {
        let mut seed = [0; 32];

        getrandom::fill(&mut seed)?;

        let mut rng = rand_chacha::ChaCha20Rng::from_seed(seed);

        Ok(Self::from_rng(&mut rng))
    }

    #[inline]
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(self.0.public_key().clone())
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let secret = self.0.to_bytes();

        debug_assert_eq!(secret.len(), Self::SIZE);

        let mut bytes = [0; Self::SIZE];

        bytes.copy_from_slice(&secret[..]);

        bytes
    }

    pub fn from_bytes(signing_key: &[u8; Self::SIZE]) -> Option<Self> {
        sqisign_rs::SigningKey::<Level3>::from_bytes(&signing_key[..])
            .ok()
            .map(Self)
    }

    #[inline]
    pub fn to_base64(&self) -> String {
        base64::encode(self.to_bytes())
    }

    pub fn from_base64(signing_key: impl AsRef<[u8]>) -> Option<Self> {
        let signing_key = base64::decode(signing_key).ok()?;

        if signing_key.len() != Self::SIZE {
            return None;
        }

        let mut buf = [0; Self::SIZE];

        buf.copy_from_slice(&signing_key[..Self::SIZE]);

        Self::from_bytes(&buf)
    }
}

impl AsRef<SigningKey> for SigningKey {
    #[inline(always)]
    fn as_ref(&self) -> &SigningKey {
        self
    }
}

impl Clone for SigningKey {
    /// Clone the key by re-decoding its serialized representation, since the
    /// underlying SQIsign signing key cannot be cloned.
    fn clone(&self) -> Self {
        let bytes = self.to_bytes();

        Self::from_bytes(&bytes)
            .expect("failed to clone a valid signing key")
    }
}

impl std::fmt::Debug for SigningKey {
    #[inline]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SigningKey")
    }
}

impl std::fmt::Display for SigningKey {
    #[inline]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_base64())
    }
}

/// Signature verifying key.
#[derive(Debug, Clone)]
pub struct VerifyingKey(PublicKey<Level3>);

impl VerifyingKey {
    /// Bytes length of the signature verifying key.
    pub const SIZE: usize = 129;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let buf = self.0.to_bytes();

        debug_assert_eq!(buf.len(), Self::SIZE);

        let mut bytes = [0; Self::SIZE];

        bytes.copy_from_slice(&buf[..]);

        bytes
    }

    pub fn from_bytes(verifying_key: &[u8; Self::SIZE]) -> Option<Self> {
        PublicKey::<Level3>::from_bytes(&verifying_key[..])
            .ok()
            .map(Self)
    }

    #[inline]
    pub fn to_base64(&self) -> String {
        base64::encode(self.to_bytes())
    }

    pub fn from_base64(verifying_key: impl AsRef<[u8]>) -> Option<Self> {
        let verifying_key = base64::decode(verifying_key).ok()?;

        if verifying_key.len() != Self::SIZE {
            return None;
        }

        let mut buf = [0; Self::SIZE];

        buf.copy_from_slice(&verifying_key[..Self::SIZE]);

        Self::from_bytes(&buf)
    }
}

impl AsRef<VerifyingKey> for VerifyingKey {
    #[inline(always)]
    fn as_ref(&self) -> &VerifyingKey {
        self
    }
}

impl From<PublicKey<Level3>> for VerifyingKey {
    #[inline(always)]
    fn from(value: PublicKey<Level3>) -> Self {
        Self(value)
    }
}

impl PartialEq for VerifyingKey {
    #[inline]
    fn eq(&self, other: &VerifyingKey) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl Eq for VerifyingKey {}

impl std::hash::Hash for VerifyingKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.to_bytes());
    }
}

impl std::fmt::Display for VerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_base64())
    }
}

#[derive(Debug, Clone)]
pub struct Signature(sqisign_rs::Signature<Level3>);

impl Signature {
    /// Bytes length of the signature.
    pub const SIZE: usize = 306;

    /// Sign provided data using signing key.
    pub fn create(
        signing_key: impl AsRef<SigningKey>,
        hash: impl AsRef<Hash>
    ) -> Result<Self, SignatureError> {
        let mut seed = [0; 32];

        getrandom::fill(&mut seed).map_err(|_| SignatureError::Entropy)?;

        let mut rng = rand_chacha::ChaCha20Rng::from_seed(seed);

        Self::create_with_rng(&mut rng, signing_key, hash)
    }

    /// Sign provided data using signing key and provided RNG.
    pub fn create_with_rng(
        rng: &mut impl CryptoRng,
        signing_key: impl AsRef<SigningKey>,
        hash: impl AsRef<Hash>
    ) -> Result<Self, SignatureError> {
        signing_key.as_ref().0.sign(
            hash.as_ref().as_bytes(),
            &mut RngAdapter(rng)
        ).map(Self).map_err(SignatureError::from)
    }

    /// Verify that signature is made for the provided data by the owner of the
    /// provided verifying key.
    pub fn verify(
        &self,
        hash: impl AsRef<Hash>,
        verifying_key: impl AsRef<VerifyingKey>
    ) -> Result<bool, SignatureError> {
        match verifying_key.as_ref().0.verify(
            hash.as_ref().as_bytes(),
            &self.0
        ) {
            Ok(()) => Ok(true),
            Err(sqisign_rs::Error::InvalidSignature) => Ok(false),
            Err(err) => Err(err.into())
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let buf = self.0.to_bytes();

        debug_assert_eq!(buf.len(), Self::SIZE);

        let mut sign = [0; Self::SIZE];

        sign.copy_from_slice(&buf[..]);

        sign
    }

    pub fn from_bytes(sign: &[u8; Self::SIZE]) -> Option<Self> {
        sqisign_rs::Signature::<Level3>::from_bytes(&sign[..])
            .ok()
            .map(Self)
    }

    #[inline]
    pub fn to_base64(&self) -> String {
        base64::encode(self.to_bytes())
    }

    pub fn from_base64(sign: impl AsRef<[u8]>) -> Option<Self> {
        let sign = base64::decode(sign).ok()?;

        if sign.len() != Self::SIZE {
            return None;
        }

        let mut buf = [0; Self::SIZE];

        buf.copy_from_slice(&sign);

        Self::from_bytes(&buf)
    }
}

impl PartialEq for Signature {
    #[inline]
    fn eq(&self, other: &Signature) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl Eq for Signature {}

impl std::hash::Hash for Signature {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.to_bytes());
    }
}

impl std::fmt::Display for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_base64())
    }
}

#[test]
fn test() -> Result<(), SignatureError> {
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([123; 32]);

    let signing_key = SigningKey::from_rng(&mut rng);
    let verifying_key = signing_key.verifying_key();

    let signing_key = SigningKey::from_base64(signing_key.to_base64()).unwrap();
    let verifying_key = VerifyingKey::from_base64(verifying_key.to_base64()).unwrap();

    let hash = Hash::calc(b"test");

    let sign = Signature::create(signing_key, hash)?;
    let sign = Signature::from_base64(sign.to_base64()).unwrap();

    assert!(sign.verify(hash, &verifying_key)?);
    assert!(!sign.verify(Hash::calc(b"another test"), &verifying_key)?);

    Ok(())
}
