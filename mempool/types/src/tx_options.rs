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

use crate::tx_origin::{LocalTxOrigin, TxOrigin};
use rpc_description::ValueHint as VH;

#[derive(Clone, Copy, Eq, PartialEq, Debug, serde::Serialize, serde::Deserialize, Default)]
pub enum TxTrustPolicy {
    /// Not supported: the mempool policy-check bypass this variant describes was never
    /// implemented. Both the mempool and the RPC surfaces reject the value with
    /// [TrustedTrustPolicyUnsupported] instead of silently downgrading it to the standard
    /// policy checks.
    Trusted,

    /// Transaction is subject to all the usual mempool policy checks.
    #[default]
    Untrusted,
}

/// The [TxTrustPolicy::Trusted] value was rejected.
///
/// The `Trusted` policy is documented as a mempool policy-check bypass, but the bypass was
/// never implemented: the transaction would have gone through all the standard checks. To
/// avoid a misleading contract, the mempool and RPC surfaces reject the value with this error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedTrustPolicyUnsupported;

impl std::fmt::Display for TrustedTrustPolicyUnsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Trusted mempool trust policy is not supported")
    }
}

impl std::error::Error for TrustedTrustPolicyUnsupported {}

#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub enum TxRelayPolicy {
    /// Transaction should be relayed by p2p if checks pass
    DoRelay,

    /// Transaction should not be relayed to peers, keeping it local
    DontRelay,
}

/// Options specifying how should a transaction be handled by mempool and p2p.
// Can be extended further with custom eviction policies, tx orphan pool policies, etc.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct TxOptions {
    /// What checks to apply to the transaction
    trust_policy: TxTrustPolicy,

    /// Whether the transaction should be relayed
    relay_policy: TxRelayPolicy,

    /// Whether the remote peer this transaction came from is an outbound (node-selected)
    /// peer. Set by the p2p layer only; never exposed through RPC overrides.
    origin_peer_outbound: bool,
}

impl TxOptions {
    /// Default options for given transaction origin
    pub const fn default_for(origin: TxOrigin) -> Self {
        let trust_policy = TxTrustPolicy::Untrusted;

        let relay_policy = match origin {
            TxOrigin::Local(origin) => match origin {
                LocalTxOrigin::Mempool => TxRelayPolicy::DontRelay,
                LocalTxOrigin::P2p => TxRelayPolicy::DoRelay,
                LocalTxOrigin::PastBlock => TxRelayPolicy::DontRelay,
            },
            TxOrigin::Remote(_) => TxRelayPolicy::DoRelay,
        };

        TxOptions {
            trust_policy,
            relay_policy,
            origin_peer_outbound: false,
        }
    }

    /// Mark the transaction as submitted by an outbound (node-selected) peer. Only the p2p
    /// layer sets this; it grants the larger outbound per-peer orphan capacity.
    pub const fn with_origin_peer_outbound(mut self, outbound: bool) -> Self {
        self.origin_peer_outbound = outbound;
        self
    }

    /// Apply given user-specified overrides to the options
    pub const fn with_overrides(mut self, overrides: TxOptionsOverrides) -> Self {
        if let Some(trust_policy) = overrides.trust_policy {
            self.trust_policy = trust_policy;
        }

        self
    }

    pub fn trust_policy(&self) -> TxTrustPolicy {
        self.trust_policy
    }

    pub fn relay_policy(&self) -> TxRelayPolicy {
        self.relay_policy
    }

    pub fn origin_peer_is_outbound(&self) -> bool {
        self.origin_peer_outbound
    }
}

/// Mechanism to apply user-specified overrides to [TxOptions].
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, Default)]
#[serde(default)]
pub struct TxOptionsOverrides {
    /// Override transaction trust policy.
    trust_policy: Option<TxTrustPolicy>,
}

impl TxOptionsOverrides {
    /// The requested trust policy override, if any
    pub fn trust_policy(&self) -> Option<TxTrustPolicy> {
        self.trust_policy
    }

    /// Create overrides with the given trust policy
    pub fn with_trust_policy(trust_policy: Option<TxTrustPolicy>) -> Self {
        Self { trust_policy }
    }

    /// Reject the unsupported [TxTrustPolicy::Trusted] override.
    pub fn reject_unsupported_trust_policy(&self) -> Result<(), TrustedTrustPolicyUnsupported> {
        match self.trust_policy {
            Some(TxTrustPolicy::Trusted) => Err(TrustedTrustPolicyUnsupported),
            _ => Ok(()),
        }
    }
}

/// RPC value hint for [TxOptionsOverrides].
///
/// `Trusted` is deliberately not offered as a choice: it is always rejected with
/// [TrustedTrustPolicyUnsupported], so advertising it would push clients that follow the
/// hint into a guaranteed runtime rejection.
impl rpc_description::HasValueHint for TxOptionsOverrides {
    const HINT_SER: VH = VH::Object(&[("trust_policy", &VH::Choice(&[&VH::StrLit("Untrusted")]))]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_and_untrusted_overrides_pass() {
        let absent = TxOptionsOverrides::default();
        assert_eq!(absent.trust_policy(), None);
        assert_eq!(absent.reject_unsupported_trust_policy(), Ok(()));

        let untrusted = TxOptionsOverrides {
            trust_policy: Some(TxTrustPolicy::Untrusted),
        };
        assert_eq!(untrusted.trust_policy(), Some(TxTrustPolicy::Untrusted));
        assert_eq!(untrusted.reject_unsupported_trust_policy(), Ok(()));
    }

    #[test]
    fn trusted_override_is_rejected() {
        let overrides = TxOptionsOverrides {
            trust_policy: Some(TxTrustPolicy::Trusted),
        };
        assert_eq!(overrides.trust_policy(), Some(TxTrustPolicy::Trusted));
        assert_eq!(
            overrides.reject_unsupported_trust_policy(),
            Err(TrustedTrustPolicyUnsupported)
        );
        assert_eq!(
            TrustedTrustPolicyUnsupported.to_string(),
            "Trusted mempool trust policy is not supported"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_and_untrusted_overrides_pass() {
        let absent = TxOptionsOverrides::default();
        assert_eq!(absent.trust_policy(), None);
        assert_eq!(absent.reject_unsupported_trust_policy(), Ok(()));

        let untrusted = TxOptionsOverrides {
            trust_policy: Some(TxTrustPolicy::Untrusted),
        };
        assert_eq!(untrusted.trust_policy(), Some(TxTrustPolicy::Untrusted));
        assert_eq!(untrusted.reject_unsupported_trust_policy(), Ok(()));
    }

    #[test]
    fn trusted_override_is_rejected() {
        let overrides = TxOptionsOverrides {
            trust_policy: Some(TxTrustPolicy::Trusted),
        };
        assert_eq!(overrides.trust_policy(), Some(TxTrustPolicy::Trusted));
        assert_eq!(
            overrides.reject_unsupported_trust_policy(),
            Err(TrustedTrustPolicyUnsupported)
        );
        assert_eq!(
            TrustedTrustPolicyUnsupported.to_string(),
            "Trusted mempool trust policy is not supported"
        );
    }
}
