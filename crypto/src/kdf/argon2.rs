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

use std::num::NonZeroUsize;

use argon2::Argon2;

use super::KdfError;
use serialization::{Decode, Encode};

#[derive(Clone, Debug, Encode, Decode, PartialEq, Eq)]
pub struct Argon2Config {
    #[codec(compact)]
    pub m_cost_memory_size: u32,
    #[codec(compact)]
    pub t_cost_iterations: u32,
    #[codec(compact)]
    pub p_cost_parallelism: u32,
}

impl Argon2Config {
    pub fn new(m_cost_memory_size: u32, t_cost_iterations: u32, p_cost_parallelism: u32) -> Self {
        Self {
            m_cost_memory_size,
            t_cost_iterations,
            p_cost_parallelism,
        }
    }
}

/// Upper bounds for the KDF parameters that may be decoded from untrusted sources, such as
/// encrypted wallet file headers. They must be generous enough to accept every
/// legitimately-created file (wallet storage: 64 MiB memory, 4 iterations, 4 lanes;
/// RPC auth: 200 KiB memory, 10 iterations, 2 lanes), while preventing a crafted file from
/// triggering huge allocations or an unbounded computation.
const MAX_M_COST_MEMORY_SIZE_KIB: u32 = 1024 * 1024; // 1 GiB of memory
const MAX_T_COST_ITERATIONS: u32 = 16;
const MAX_P_COST_PARALLELISM: u32 = 64;
const MAX_HASH_LEN: u32 = 1024 * 1024; // 1 MiB hash

fn ensure_param_within_bounds(
    parameter: &'static str,
    value: u32,
    max_value: u32,
) -> Result<(), KdfError> {
    if value > max_value {
        return Err(KdfError::KdfParamAboveMaximum {
            parameter,
            value: value.into(),
            max_value: max_value.into(),
        });
    }
    Ok(())
}

pub fn argon2id_hash(
    config: &Argon2Config,
    salt: &[u8],
    desired_hash_len: NonZeroUsize,
    password: &[u8],
) -> Result<Vec<u8>, KdfError> {
    // These values drive memory allocations and the number of hashing iterations, so
    // check them before using them, in particular when they come from a decoded
    // (potentially crafted) KDF challenge.
    ensure_param_within_bounds(
        "memory size (KiB)",
        config.m_cost_memory_size,
        MAX_M_COST_MEMORY_SIZE_KIB,
    )?;
    ensure_param_within_bounds(
        "iterations",
        config.t_cost_iterations,
        MAX_T_COST_ITERATIONS,
    )?;
    ensure_param_within_bounds(
        "parallelism",
        config.p_cost_parallelism,
        MAX_P_COST_PARALLELISM,
    )?;
    ensure_param_within_bounds(
        "hash length",
        desired_hash_len
            .get()
            .try_into()
            .map_err(|_| KdfError::InvalidHashSize)?,
        MAX_HASH_LEN,
    )?;

    let params = argon2::Params::new(
        config.m_cost_memory_size,
        config.t_cost_iterations,
        config.p_cost_parallelism,
        Some(desired_hash_len.into()),
    )?;
    let context = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut result = vec![0; desired_hash_len.into()];
    context.hash_password_into(password, salt, &mut result)?;
    Ok(result)
}

#[cfg(test)]
pub mod test {
    use hex::ToHex;

    use super::*;

    // test values taken from https://argon2.online/

    #[test]
    fn chosen_text1() {
        let salt = b"some salt";
        let hash = argon2id_hash(
            &Argon2Config::new(700, 16, 2),
            salt,
            32.try_into().unwrap(),
            b"password",
        );
        let hash = hash.unwrap();
        let hash_hex: String = hash.encode_hex();
        assert_eq!(
            hash_hex,
            "0b549350ae93d48747c5b3a676589279a3cce4a7b9de79494e2f0b7193d0ae9b"
        );
    }

    #[test]
    fn chosen_text2() {
        let salt = b"some salt";
        let hash = argon2id_hash(
            &Argon2Config::new(400, 16, 2),
            salt,
            32.try_into().unwrap(),
            b"password",
        );
        let hash = hash.unwrap();
        let hash_hex: String = hash.encode_hex();
        assert_eq!(
            hash_hex,
            "f6acd6dc507655ef500975881f6ba642eb03d04ce71d3b3a139e04b321daa88a"
        );
    }

    #[test]
    fn chosen_text3() {
        let salt = b"some salt";
        let hash = argon2id_hash(
            &Argon2Config::new(700, 12, 2),
            salt,
            32.try_into().unwrap(),
            b"password",
        );
        let hash = hash.unwrap();
        let hash_hex: String = hash.encode_hex();
        assert_eq!(
            hash_hex,
            "e57d0a6482f160a9f9f6c23f480eb478fcf5b13e07445514a7d4d6e48c52c5e3"
        );
    }

    #[test]
    fn chosen_text4() {
        let salt = b"some salt";
        let hash = argon2id_hash(
            &Argon2Config::new(700, 16, 4),
            salt,
            32.try_into().unwrap(),
            b"password",
        );
        let hash = hash.unwrap();
        let hash_hex: String = hash.encode_hex();
        assert_eq!(
            hash_hex,
            "6e7833c72c1eaa5388b389f1cb657ee27858f062a164763d041c880fe7ced6d7"
        );
    }

    #[test]
    fn chosen_text5() {
        let salt = b"some salt";
        let hash = argon2id_hash(
            &Argon2Config::new(700, 16, 6),
            salt,
            32.try_into().unwrap(),
            b"password",
        );
        let hash = hash.unwrap();
        let hash_hex: String = hash.encode_hex();
        assert_eq!(
            hash_hex,
            "8dd956b8a3d0e0a28905a70cff97a63ecc764af44b73daaef608de5a593e7ea7"
        );
    }

    #[test]
    fn chosen_text6() {
        let salt = b"some salt";
        let hash = argon2id_hash(
            &Argon2Config::new(500, 16, 2),
            salt,
            32.try_into().unwrap(),
            b"password",
        );
        let hash = hash.unwrap();
        let hash_hex: String = hash.encode_hex();
        assert_eq!(
            hash_hex,
            "5aa54fa17129a5488e51a8c8ba6754921dfb0cbd88013942a4705ecb1789ab11"
        );
    }

    #[test]
    fn chosen_text7() {
        let salt = b"some salt";
        let hash = argon2id_hash(
            &Argon2Config::new(500, 16, 2),
            salt,
            32.try_into().unwrap(),
            b"another password",
        );
        let hash = hash.unwrap();
        let hash_hex: String = hash.encode_hex();
        assert_eq!(
            hash_hex,
            "d3fd0dc78bceed1c87d303aaead74177676157bed51b9e5479e09c905c5bf2b4"
        );
    }

    #[test]
    fn chosen_text8() {
        let salt = b"some salt";
        let hash = argon2id_hash(
            &Argon2Config::new(500, 16, 2),
            salt,
            16.try_into().unwrap(),
            b"another password",
        );
        let hash = hash.unwrap();
        let hash_hex: String = hash.encode_hex();
        assert_eq!(hash_hex, "1e67dcc183faab8ef49c5dcad921656d");
    }

    #[test]
    fn chosen_text9() {
        let salt = b"another salt";
        let hash = argon2id_hash(
            &Argon2Config::new(500, 16, 2),
            salt,
            32.try_into().unwrap(),
            b"another password",
        );
        let hash = hash.unwrap();
        let hash_hex: String = hash.encode_hex();
        assert_eq!(
            hash_hex,
            "495205d26d5184c4b90e41c98cd067f85b67cc303d86391dfd16436f5d272e58"
        );
    }

    #[test]
    fn chosen_text10() {
        let salt = b"another salt";
        let hash = argon2id_hash(
            &Argon2Config::new(500, 16, 2),
            salt,
            16.try_into().unwrap(),
            b"another password",
        );
        let hash = hash.unwrap();
        let hash_hex: String = hash.encode_hex();
        assert_eq!(hash_hex, "24d0c2a85b9103e6adba63dcfaac86f7");
    }

    #[test]
    fn absurd_parameters_are_rejected() {
        // A huge memory size would otherwise drive a huge allocation
        let err = argon2id_hash(
            &Argon2Config::new(u32::MAX, 2, 1),
            b"some salt",
            32.try_into().unwrap(),
            b"password",
        )
        .unwrap_err();
        assert!(matches!(err, KdfError::KdfParamAboveMaximum { .. }));

        // A huge iteration count would otherwise drive an unbounded computation
        let err = argon2id_hash(
            &Argon2Config::new(1024, u32::MAX, 1),
            b"some salt",
            32.try_into().unwrap(),
            b"password",
        )
        .unwrap_err();
        assert!(matches!(err, KdfError::KdfParamAboveMaximum { .. }));

        // A huge hash length would otherwise drive a huge allocation
        let err = argon2id_hash(
            &Argon2Config::new(1024, 2, 1),
            b"some salt",
            NonZeroUsize::new(2 * 1024 * 1024).unwrap(),
            b"password",
        )
        .unwrap_err();
        assert!(matches!(err, KdfError::KdfParamAboveMaximum { .. }));
    }
}
