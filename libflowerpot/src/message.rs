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

use crate::crypto::hash::Hash;
use crate::crypto::sign::{SigningKey, VerifyingKey, Signature, SignatureError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MessageDecodeError {
    #[error("encoded message is too short: got {got} bytes, at least {expected} expected")]
    TooShort {
        got: usize,
        expected: usize
    },

    #[error("unsupported message format: {0:0X}")]
    UnsupportedFormat(u8),

    #[error("invalid message author verifying key")]
    InvalidVerifyingKey,

    #[error("invalid message signature format")]
    InvalidSignature
}

// FIXME: it's currently impossible to implement a Storage outside of this lib
//        because it's impossible to construct Message struct outside of it from
//        raw parts.

/// Message is the smallest, atomic value made by the library users. Messages
/// should be used to share data between the library users.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Virtually constructed hash of the message. Calculated in runtime from
    /// data. Used to identify messages.
    pub(crate) hash: Hash,

    /// Binary content of the message. Practically not limited in size, but the
    /// limit can be applied by the node implementation individually.
    pub(crate) data: Box<[u8]>,

    /// Verifying key of the message author.
    pub(crate) author: VerifyingKey,

    /// Digital signature proving the message validity.
    pub(crate) sign: Signature
}

impl Message {
    /// Create new message.
    pub fn create(
        signing_key: impl AsRef<SigningKey>,
        data: impl Into<Box<[u8]>>
    ) -> Result<Self, SignatureError> {
        let signing_key = signing_key.as_ref();
        let data: Box<[u8]> = data.into();

        let hash = Hash::calc(&data);

        Ok(Self {
            hash,
            data,
            author: signing_key.verifying_key(),
            sign: Signature::create(
                signing_key,
                hash
            )?
        })
    }

    /// Get current message hash.
    ///
    /// This value is pre-calculated for performance reasons and is stored in
    /// the struct, so no computations are performed.
    #[inline]
    pub const fn hash(&self) -> &Hash {
        &self.hash
    }

    /// Get current message data.
    #[inline]
    pub const fn data(&self) -> &[u8] {
        &self.data
    }

    /// Get verifying key of the current message's author.
    #[inline]
    pub const fn author(&self) -> &VerifyingKey {
        &self.author
    }

    /// Get current message signature.
    #[inline]
    pub const fn sign(&self) -> &Signature {
        &self.sign
    }

    /// Verify that the signature is valid for the message data and derive the
    /// message's author.
    #[inline]
    pub fn verify(&self) -> Result<(bool, VerifyingKey), SignatureError> {
        let is_valid = self.sign.verify(self.hash, &self.author)?;

        Ok((is_valid, self.author.clone()))
    }

    /// Encode current message into a binary representation.
    pub fn to_bytes(&self) -> Box<[u8]> {
        let mut bytes = Vec::with_capacity(
            1 + VerifyingKey::SIZE + Signature::SIZE + self.data.len()
        );

        // Message format version.
        bytes.push(0);

        // Message author verifying key (fixed size).
        bytes.extend(self.author.to_bytes());

        // Message signature (fixed size).
        bytes.extend(self.sign.to_bytes());

        // Message data (rest of the message so no length needed).
        bytes.extend(&self.data);

        bytes.into_boxed_slice()
    }

    /// Decode message from a binary representation.
    pub fn from_bytes(
        bytes: impl AsRef<[u8]>
    ) -> Result<Self, MessageDecodeError> {
        let bytes = bytes.as_ref();
        let n = bytes.len();

        // Format byte + author verifying key + signature.
        if n < VerifyingKey::SIZE + Signature::SIZE + 1 {
            return Err(MessageDecodeError::TooShort {
                got: n,
                expected: VerifyingKey::SIZE + Signature::SIZE + 1
            });
        }

        // Check that the format byte is 0 (there's no different format now).
        if bytes[0] != 0 {
            return Err(MessageDecodeError::UnsupportedFormat(bytes[0]));
        }

        // Read the author's verifying key.
        let mut author = [0; VerifyingKey::SIZE];

        author.copy_from_slice(&bytes[1..VerifyingKey::SIZE + 1]);

        let author = VerifyingKey::from_bytes(&author)
            .ok_or(MessageDecodeError::InvalidVerifyingKey)?;

        // Read the signature.
        let mut sign = [0; Signature::SIZE];

        sign.copy_from_slice(
            &bytes[VerifyingKey::SIZE + 1..VerifyingKey::SIZE + Signature::SIZE + 1]
        );

        let sign = Signature::from_bytes(&sign)
            .ok_or(MessageDecodeError::InvalidSignature)?;

        let data = &bytes[VerifyingKey::SIZE + Signature::SIZE + 1..];

        Ok(Self {
            hash: Hash::calc(data),
            data: data.to_vec().into_boxed_slice(),
            author,
            sign
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get_message() -> Result<(SigningKey, Message), Box<dyn std::error::Error>> {
        use rand_chacha::rand_core::SeedableRng;

        let mut rand = rand_chacha::ChaCha20Rng::seed_from_u64(123);

        let signing_key = SigningKey::from_rng(&mut rand);

        let message = Message::create(
            &signing_key,
            b"hello, world!".to_vec()
        )?;

        Ok((signing_key, message))
    }

    #[test]
    fn validate() -> Result<(), Box<dyn std::error::Error>> {
        let (signing_key, message) = get_message()?;

        let (is_valid, author) = message.verify()?;

        assert!(is_valid);
        assert_eq!(message.hash().to_base64(), "vkhPqCNXEhkbIzEYoEuoXKLwdRCjHpk9yGjncZlOQLs=");
        assert_eq!(author, signing_key.verifying_key());
        assert_eq!(message.data(), b"hello, world!");

        Ok(())
    }

    #[test]
    fn serialize() -> Result<(), Box<dyn std::error::Error>> {
        let (_, message) = get_message()?;

        let serialized = message.to_bytes();

        assert_eq!(Message::from_bytes(serialized)?, message);

        Ok(())
    }
}
