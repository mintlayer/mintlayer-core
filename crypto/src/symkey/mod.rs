// Copyright (c) 2022 RBB S.r.l
// opensource@mintlayer.org
// SPDX-License-Identifier: MIT
// Licensed under the MIT License;
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// https://github.com/mintlayer/mintlayer-core/blob/master/LICENSE
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use randomness::{CryptoRng, RngExt as _};

mod chacha20poly1305;

use serialization::{Decode, Encode};

use thiserror::Error;

#[derive(Debug, PartialEq, Eq, Clone, Error)]
pub enum Error {
    #[error("Encryption error: {0}")]
    EncryptionError(String),
    #[error("Cipher text is shorter than allowed: {0} < minimum {1}")]
    CipherTextTooShort(usize, usize),
    #[error("Decryption error: {0}")]
    DecryptionError(String),
    #[error("Raw Key bytes wrong size: {0} expected {1}")]
    WrongLenKeyBytes(usize, usize),
}

use self::chacha20poly1305::Chacha20poly1305Key;

#[derive(Debug, PartialEq, Eq, Copy, Clone, Decode, Encode)]
pub enum SymmetricKeyKind {
    XChacha20Poly1305,
}

pub const fn key_size(kind: SymmetricKeyKind) -> usize {
    match kind {
        SymmetricKeyKind::XChacha20Poly1305 => Chacha20poly1305Key::KEY_LEN,
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Decode, Encode)]
enum SymmetricKeyHolder {
    #[codec(index = 0)]
    XChacha20Poly1305(Chacha20poly1305Key),
}

#[derive(PartialEq, Eq, Clone, Decode, Encode)]
pub struct SymmetricKey {
    key: SymmetricKeyHolder,
}

impl std::fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Keep the key material out of the formatted output; this type can end up in
        // log lines through derived Debug impls of larger structures.
        f.write_str("SymmetricKey(<redacted>)")
    }
}

impl SymmetricKey {
    pub fn new<R: CryptoRng>(kind: SymmetricKeyKind, rng: &mut R) -> Self {
        let key = match kind {
            SymmetricKeyKind::XChacha20Poly1305 => {
                SymmetricKeyHolder::XChacha20Poly1305(Chacha20poly1305Key::new_from_array(
                    rng.random::<[u8; Chacha20poly1305Key::KEY_LEN]>(),
                ))
            }
        };
        Self { key }
    }

    pub fn from_raw_key(kind: SymmetricKeyKind, bytes_slice: &[u8]) -> Result<Self, Error> {
        let key = match kind {
            SymmetricKeyKind::XChacha20Poly1305 => SymmetricKeyHolder::XChacha20Poly1305(
                Chacha20poly1305Key::new_from_bytes_slice(bytes_slice)?,
            ),
        };
        Ok(Self { key })
    }

    pub fn encrypt<R: CryptoRng>(
        &self,
        message: &[u8],
        rng: &mut R,
        associated_data: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        match &self.key {
            SymmetricKeyHolder::XChacha20Poly1305(k) => {
                k.encrypt(message, rng, associated_data.unwrap_or(b""))
            }
        }
    }

    pub fn decrypt(
        &self,
        cipher_text: &[u8],
        associated_data: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        match &self.key {
            SymmetricKeyHolder::XChacha20Poly1305(k) => k.decrypt(cipher_text, associated_data),
        }
    }
}

#[cfg(test)]
mod test {
    use hex::FromHex;
    use serialization::DecodeAll;

    use randomness::make_true_rng;

    use super::*;

    #[test]
    fn encode_then_decode_key_from_slice() {
        let mut rng = make_true_rng();
        let bytes = rng.random::<[u8; Chacha20poly1305Key::KEY_LEN]>();
        let key = SymmetricKey::from_raw_key(SymmetricKeyKind::XChacha20Poly1305, &bytes).unwrap();
        let encoded = key.encode();
        let decoded = SymmetricKey::decode_all(&mut encoded.as_slice()).unwrap();
        assert_eq!(key, decoded);
    }

    #[test]
    fn key_debug_hides_key_material() {
        let mut rng = make_true_rng();
        let bytes = rng.random::<[u8; Chacha20poly1305Key::KEY_LEN]>();
        let key = SymmetricKey::from_raw_key(SymmetricKeyKind::XChacha20Poly1305, &bytes).unwrap();

        assert_eq!(format!("{key:?}"), "SymmetricKey(<redacted>)");
    }

    #[test]
    fn construct_key_from_slice_random_size() {
        let mut rng = make_true_rng();
        let bytes: Vec<u8> = (0..rng.random_range(0..100)).map(|_| rng.random::<u8>()).collect();
        let result =
            SymmetricKey::from_raw_key(SymmetricKeyKind::XChacha20Poly1305, bytes.as_slice());
        if bytes.len() == Chacha20poly1305Key::KEY_LEN {
            assert!(result.is_ok());
        } else {
            assert_eq!(
                result,
                Err(Error::WrongLenKeyBytes(
                    bytes.len(),
                    Chacha20poly1305Key::KEY_LEN
                ))
            );
        }
    }

    #[test]
    fn encode_then_decode() {
        let mut rng = make_true_rng();
        let key = SymmetricKey::new(SymmetricKeyKind::XChacha20Poly1305, &mut rng);
        let encoded = key.encode();
        let decoded = SymmetricKey::decode_all(&mut encoded.as_slice()).unwrap();
        assert_eq!(key, decoded);
    }

    #[test]
    fn encrypt_then_decrypt() {
        let mut rng = make_true_rng();
        let key = SymmetricKey::new(SymmetricKeyKind::XChacha20Poly1305, &mut rng);
        let message_len = 1 + rng.random::<u32>() % 10000;
        let message = (0..message_len).map(|_| rng.random::<u8>()).collect::<Vec<_>>();
        let encrypted = key.encrypt(&message, &mut rng, None).unwrap();
        let decrypted = key.decrypt(&encrypted, None).unwrap();
        assert_eq!(message, decrypted);
    }

    #[test]
    fn encrypt_then_decrypt_with_associated_data() {
        let mut rng = make_true_rng();
        let key = SymmetricKey::new(SymmetricKeyKind::XChacha20Poly1305, &mut rng);
        let message_len = 1 + rng.random::<u32>() % 10000;
        let aead_len = 1 + rng.random::<u32>() % 10000;
        let message = (0..message_len).map(|_| rng.random::<u8>()).collect::<Vec<_>>();
        let aead = (0..aead_len).map(|_| rng.random::<u8>()).collect::<Vec<_>>();
        let encrypted = key.encrypt(&message, &mut rng, Some(&aead)).unwrap();
        let decrypted = key.decrypt(&encrypted, Some(&aead)).unwrap();
        assert_eq!(message, decrypted);
    }

    #[test]
    fn select_text() {
        let message = b"Hello there! Great to see you!".as_slice();
        let key_hex = "00a824a1cff88c1acdbb481c75ee60c35e99f1edb0704b5eeb2684c469891a58fa";
        let key_bin = Vec::from_hex(key_hex).unwrap();
        let key = SymmetricKey::decode_all(&mut key_bin.as_slice()).unwrap();
        let encrypted_hex = "83ad5caae9782309d0d3b74be26629f879d331ab069e54b7d7079d24e509cf5af08ff9cecb8b50693bbd4aa0b0114b0d25bd0f0a079c66868b8b86a7c3e592d71ce3a9a47fd9";
        let encrypted = Vec::from_hex(encrypted_hex).unwrap();
        let decrypted = key.decrypt(&encrypted, None).unwrap();
        assert_eq!(message, decrypted);
    }
}
