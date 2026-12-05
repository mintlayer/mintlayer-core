// Copyright (c) 2023 RBB S.r.l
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

use common::chain::{TxInput, TxOutput, block::consensus_data::PoSData};
use utils::ensure;
use utxo::UtxosView;

use crate::pos::error::ConsensusPoSError;

/// Ensure the number of kernel witnesses matches the number of kernel inputs.
///
/// Both vectors are decoded from the attacker-controlled block header; if their
/// lengths differ, the input verification on the block connect path cannot pair
/// each witness with its kernel input, so the block must be rejected here, before
/// any state is connected.
pub fn check_kernel_witnesses(pos_data: &PoSData) -> Result<(), ConsensusPoSError> {
    ensure!(
        pos_data.kernel_witness().len() == pos_data.kernel_inputs().len(),
        ConsensusPoSError::KernelWitnessesAndInputsCountMismatch {
            kernel_inputs_count: pos_data.kernel_inputs().len(),
            kernel_witness_count: pos_data.kernel_witness().len(),
        }
    );

    Ok(())
}

pub fn get_kernel_output<U: UtxosView>(
    kernel_inputs: &[TxInput],
    utxos_view: &U,
) -> Result<TxOutput, ConsensusPoSError> {
    match kernel_inputs {
        [] => Err(ConsensusPoSError::NoKernel),
        [kernel_input] => {
            let kernel_outpoint = kernel_input
                .utxo_outpoint()
                .ok_or(ConsensusPoSError::KernelOutpointMustBeUtxo)?;
            let kernel_output = utxos_view
                .utxo(kernel_outpoint)
                .map_err(|_| ConsensusPoSError::FailedToFetchUtxo)?
                .ok_or(ConsensusPoSError::MissingKernelUtxo)?;

            Ok(kernel_output.take_output())
        }
        // in general this should not be an issue, but we have to first study this security model with one kernel
        _ => Err(ConsensusPoSError::MultipleKernels),
    }
}

#[cfg(test)]
mod tests {
    use common::chain::{
        Transaction, TxInput, block::consensus_data::PoSData, signature::inputsig::InputWitness,
    };
    use common::primitives::{Compact, H256, Id};
    use crypto::vrf::{VRFKeyKind, VRFPrivateKey, transcript::no_rng::VRFTranscript};
    use rstest::rstest;
    use test_utils::random::{Seed, make_seedable_rng};

    use super::*;

    fn make_kernel_input() -> TxInput {
        TxInput::from_utxo(
            common::chain::OutPointSourceId::Transaction(Id::<Transaction>::new(H256::zero())),
            0,
        )
    }

    fn make_pos_data(kernel_inputs: Vec<TxInput>, kernel_witness: Vec<InputWitness>) -> PoSData {
        let mut rng = make_seedable_rng(Seed::from_entropy());
        let (vrf_sk, _) = VRFPrivateKey::new_from_rng(&mut rng, VRFKeyKind::Schnorrkel);
        PoSData::new(
            kernel_inputs,
            kernel_witness,
            common::chain::PoolId::new(H256::zero()),
            vrf_sk.produce_vrf_data(VRFTranscript::new(b"check_kernel_witnesses")),
            Compact(1),
        )
    }

    #[rstest]
    #[trace]
    #[case(Seed::from_entropy())]
    fn kernel_witness_count_must_match_kernel_inputs_count(#[case] seed: Seed) {
        let _ = seed;

        // One kernel input without any witness must be rejected
        let pos_data = make_pos_data(vec![make_kernel_input()], vec![]);
        assert_eq!(
            check_kernel_witnesses(&pos_data),
            Err(ConsensusPoSError::KernelWitnessesAndInputsCountMismatch {
                kernel_inputs_count: 1,
                kernel_witness_count: 0,
            })
        );
    }

    #[rstest]
    #[trace]
    #[case(Seed::from_entropy())]
    fn matching_kernel_witness_count_is_accepted(#[case] seed: Seed) {
        let _ = seed;

        let pos_data = make_pos_data(
            vec![make_kernel_input()],
            vec![InputWitness::NoSignature(None)],
        );
        assert_eq!(check_kernel_witnesses(&pos_data), Ok(()));
    }
}
