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

mod aux_data_provider;
pub mod extended;
pub mod hdkd;
mod key_holder;
pub mod secp256k1;
pub mod signature;

use randomness::{CryptoRng, make_true_rng};
use serialization::{Decode, Encode, hex_encoded::HexEncoded};

use crate::key::{
    Signature::Secp256k1Schnorr,
    secp256k1::{Secp256k1PrivateKey, Secp256k1PublicKey},
};

use self::key_holder::{PrivateKeyHolder, PublicKeyHolder};

pub use aux_data_provider::{
    PredefinedSigAuxDataProvider, Secp256k1SchnorrAuxDataProvider, SigAuxDataProvider,
};
pub use signature::Signature;

#[derive(thiserror::Error, Debug, PartialEq, Eq, PartialOrd, Ord, Clone)]
pub enum SignatureError {
    #[error("Failed to construct a valid signature")]
    SignatureConstructionError,
}

#[must_use]
#[derive(Debug, PartialEq, Eq, Clone, strum::EnumIter)]
pub enum KeyKind {
    Secp256k1Schnorr,
}

#[must_use]
#[derive(Debug, PartialEq, Eq, Clone, Decode, Encode)]
pub struct PrivateKey {
    key: PrivateKeyHolder,
}

#[must_use]
#[derive(Debug, PartialOrd, Ord, PartialEq, Eq, Clone, Decode, Encode)]
pub struct PublicKey {
    pub_key: PublicKeyHolder,
}

impl serde::Serialize for PublicKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        HexEncoded::new(self).serialize(serializer)
    }
}

impl<'d> serde::Deserialize<'d> for PublicKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'d>,
    {
        HexEncoded::<PublicKey>::deserialize(deserializer).map(|hex| hex.take())
    }
}

impl rpc_description::HasValueHint for PublicKey {
    const HINT_SER: rpc_description::ValueHint = rpc_description::ValueHint::HEX_STRING;
}

impl PrivateKey {
    pub fn new_from_entropy(key_kind: KeyKind) -> (PrivateKey, PublicKey) {
        Self::new_from_rng(&mut make_true_rng(), key_kind)
    }

    pub fn new_from_rng(rng: &mut impl CryptoRng, key_kind: KeyKind) -> (PrivateKey, PublicKey) {
        match key_kind {
            KeyKind::Secp256k1Schnorr => {
                let k = Secp256k1PrivateKey::new(rng);
                (k.0.into(), k.1.into())
            }
        }
    }

    pub fn kind(&self) -> KeyKind {
        match self.key {
            PrivateKeyHolder::Secp256k1Schnorr(_) => KeyKind::Secp256k1Schnorr,
        }
    }

    pub(crate) fn get_internal_key(&self) -> &PrivateKeyHolder {
        &self.key
    }

    pub fn sign_message<AuxP: SigAuxDataProvider + ?Sized>(
        &self,
        msg: &[u8],
        aux_data_provider: &mut AuxP,
    ) -> Result<Signature, SignatureError> {
        let signature = match &self.key {
            PrivateKeyHolder::Secp256k1Schnorr(k) => {
                Secp256k1Schnorr(k.sign_message(msg, aux_data_provider))
            }
        };
        Ok(signature)
    }
}

impl From<Secp256k1PrivateKey> for PrivateKey {
    fn from(sk: Secp256k1PrivateKey) -> Self {
        Self {
            key: PrivateKeyHolder::Secp256k1Schnorr(sk),
        }
    }
}

impl PublicKey {
    pub fn from_private_key(private_key: &PrivateKey) -> Self {
        match private_key.get_internal_key() {
            PrivateKeyHolder::Secp256k1Schnorr(k) => Secp256k1PublicKey::from_private_key(k).into(),
        }
    }

    pub fn kind(&self) -> KeyKind {
        match self.pub_key {
            PublicKeyHolder::Secp256k1Schnorr(_) => KeyKind::Secp256k1Schnorr,
        }
    }

    #[must_use]
    pub fn verify_message(&self, signature: &Signature, msg: &[u8]) -> bool {
        match &self.pub_key {
            PublicKeyHolder::Secp256k1Schnorr(k) => match signature {
                Secp256k1Schnorr(s) => k.verify_message(s, msg),
            },
        }
    }

    /// Canonical identity of the public key used by the Schnorr verifier.
    pub fn schnorr_verification_key(&self) -> [u8; 32] {
        match &self.pub_key {
            PublicKeyHolder::Secp256k1Schnorr(key) => key.x_only_public_key().serialize(),
        }
    }

    pub fn is_aggregable(&self) -> bool {
        match self.pub_key {
            PublicKeyHolder::Secp256k1Schnorr(_) => false,
        }
    }
}

impl From<Secp256k1PublicKey> for PublicKey {
    fn from(pk: Secp256k1PublicKey) -> Self {
        Self {
            pub_key: PublicKeyHolder::Secp256k1Schnorr(pk),
        }
    }
}

impl TryFrom<PublicKey> for Secp256k1PublicKey {
    type Error = std::convert::Infallible;

    fn try_from(value: PublicKey) -> Result<Self, Self::Error> {
        match value.pub_key {
            PublicKeyHolder::Secp256k1Schnorr(pub_key) => Ok(pub_key),
        }
    }
}

#[cfg(test)]
mod test {
    use rstest::rstest;

    use randomness::RngExt as _;
    use test_utils::random::{Seed, make_seedable_rng};

    use super::*;

    #[rstest]
    #[trace]
    #[case(Seed::from_entropy())]
    fn sign_and_verify_secp256k1schnorr(#[case] seed: Seed) {
        let mut rng = make_seedable_rng(seed);
        let (sk, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
        assert_eq!(sk.kind(), KeyKind::Secp256k1Schnorr);
        let msg_size = rng.random_range(1..=10000);
        let msg: Vec<u8> = (0..msg_size).map(|_| rng.random::<u8>()).collect();
        let sig = sk.sign_message(&msg, &mut rng).unwrap();
        assert!(pk.verify_message(&sig, &msg));
    }
}
