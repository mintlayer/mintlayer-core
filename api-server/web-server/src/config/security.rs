// Copyright (c) 2026 RBB S.r.l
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

use std::{net::SocketAddr, num::NonZeroU32, path::Path};

use serde::Deserialize;

use crate::api::rate_limit::{REQUEST_RATE_LIMIT_BURST, REQUEST_RATE_LIMIT_REFILL_PER_SEC};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSecurityConfig {
    #[serde(default, deserialize_with = "deserialize_origins")]
    pub(crate) allowed_origins: Option<Vec<String>>,
    pub(crate) rate_limit: Option<WebRateLimit>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WebRateLimit {
    pub(crate) burst: NonZeroU32,
    pub(crate) refill_per_second: NonZeroU32,
}

impl WebSecurityConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let content = std::fs::read_to_string(path).map_err(|err| {
            format!(
                "Cannot read Explorer security config {}: {err}",
                path.display()
            )
        })?;
        Self::parse(&content)
    }

    pub fn parse(content: &str) -> Result<Self, String> {
        // Do not include raw TOML or invalid values in errors.
        toml::from_str(content).map_err(|_| {
            "Invalid Explorer security TOML; check field names, exact HTTP(S) origins, and positive rate limits".to_owned()
        })
    }

    pub fn validate_listener(&self, address: SocketAddr) -> Result<(), String> {
        if !address.ip().is_loopback()
            && self.rate_limit.is_some_and(|limit| {
                limit.burst.get() > REQUEST_RATE_LIMIT_BURST
                    || limit.refill_per_second.get() > REQUEST_RATE_LIMIT_REFILL_PER_SEC
            })
        {
            return Err("Raised Explorer request limits require a loopback listener".to_owned());
        }
        Ok(())
    }
}

fn deserialize_origins<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error> {
    let origins = Option::<Vec<String>>::deserialize(deserializer)?;
    for origin in origins.iter().flatten() {
        if origin.contains('*')
            || !url::Url::parse(origin).is_ok_and(|url| {
                matches!(url.scheme(), "http" | "https")
                    && url.origin().ascii_serialization() == *origin
            })
        {
            return Err(serde::de::Error::custom("expected an exact HTTP(S) origin"));
        }
    }
    Ok(origins)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_http_origins_are_accepted() {
        for origin in [
            "*",
            "https://*.example.org",
            "null",
            "file://local",
            "https://example.org/",
            "https://user@example.org",
            "http://localhost?query",
            "http://localhost:80",
        ] {
            assert!(
                toml::from_str::<WebSecurityConfig>(&format!("allowed_origins = ['{origin}']"))
                    .is_err(),
                "{origin}"
            );
        }
        assert!(
            WebSecurityConfig::parse(
                "allowed_origins = ['https://example.org', 'http://[::1]:5173']"
            )
            .is_ok()
        );
    }

    #[test]
    fn raised_request_budgets_require_loopback() {
        for (burst, rate, accepts_public) in
            [(600, 100, true), (601, 100, false), (600, 101, false), (5, 20, true)]
        {
            let settings = WebSecurityConfig::parse(&format!(
                "[rate_limit]\nburst = {burst}\nrefill_per_second = {rate}"
            ))
            .unwrap();
            assert_eq!(
                settings.validate_listener("0.0.0.0:3000".parse().unwrap()).is_ok(),
                accepts_public
            );
            assert!(settings.validate_listener("[::1]:3000".parse().unwrap()).is_ok());
        }
        assert!(
            WebSecurityConfig::parse("[rate_limit]\nburst = 0\nrefill_per_second = 10").is_err()
        );
        assert!(
            WebSecurityConfig::parse("[rate_limit]\nburst = 1\nrefill_per_second = 0").is_err()
        );
        assert!(WebSecurityConfig::parse("unknown = true").is_err());
    }
}
