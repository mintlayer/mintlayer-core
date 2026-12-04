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

use std::{
    io::Write,
    path::{Path, PathBuf},
};

use logging::log;
use randomness::{CryptoRng, distributions::SampleString, make_true_rng};
use utils::cookie::COOKIE_FILENAME;

const COOKIE_PASSWORD_LEN: usize = 32;
const COOKIE_USERNAME: &str = "__cookie__";

// TODO: Add support for hashed passwords (--rpcauth in Bitcoin Core)

pub struct RpcCreds {
    username: String,
    password: String,
    cookie_file: Option<PathBuf>,
}

fn gen_password(rng: &mut impl CryptoRng, len: usize) -> String {
    randomness::distributions::Alphanumeric.sample_string(rng, len)
}

fn write_file_atomically(path: &Path, data: &str) -> Result<(), std::io::Error> {
    // A random suffix prevents collisions between concurrent processes and rules out a
    // symlink attack against the previously predictable "<file>.tmp" name.
    let random_suffix = gen_password(&mut make_true_rng(), 16);
    let mut tmp_file_name = path.as_os_str().to_os_string();
    tmp_file_name.push(format!(".{random_suffix}.tmp"));
    let path_tmp = PathBuf::from(tmp_file_name);

    let mut options = std::fs::OpenOptions::new();

    #[cfg(unix)]
    {
        // Prevent other users from reading the file
        use std::os::unix::prelude::OpenOptionsExt;
        options.mode(0o600);
    }

    // `create_new` never follows a symlink and always starts with an empty file, so the
    // content can neither be truncated by an attacker nor mixed with stale data.
    options.write(true).create_new(true);

    let mut file = options.open(&path_tmp)?;
    if let Err(e) = file.write_all(data.as_bytes()) {
        let _ = std::fs::remove_file(&path_tmp);
        return Err(e);
    }

    if let Err(e) = std::fs::rename(&path_tmp, path) {
        let _ = std::fs::remove_file(&path_tmp);
        return Err(e);
    }

    Ok(())
}

#[derive(thiserror::Error, Debug)]
pub enum RpcCredsError {
    #[error("Cookie file cannot be used with username/password")]
    InvalidCookieFileConfig,
    #[error("Invalid symbol '{0}' in RPC username")]
    InvalidSymbolsInUsername(char),
    #[error("Failed to create cookie file: {0}: {1}")]
    CookieFileIoError(PathBuf, std::io::Error),
    #[error("Both RPC username and password must be set or unset, together")]
    InvalidUsernamePasswordConfig,
}

impl RpcCreds {
    pub fn new(
        data_dir: impl AsRef<Path>,
        username: Option<impl AsRef<str>>,
        password: Option<impl AsRef<str>>,
        cookie_file: Option<impl AsRef<str>>,
    ) -> Result<Self, RpcCredsError> {
        match (username, password) {
            (Some(username), Some(password)) => {
                utils::ensure!(
                    cookie_file.is_none(),
                    RpcCredsError::InvalidCookieFileConfig
                );
                Self::basic(username, password)
            }

            (None, None) => {
                let cookie_file = match cookie_file {
                    Some(cookie_file) => cookie_file.as_ref().into(),
                    None => data_dir.as_ref().join(COOKIE_FILENAME),
                };
                Self::cookie_file(cookie_file)
            }

            _ => Err(RpcCredsError::InvalidUsernamePasswordConfig),
        }
    }

    pub fn cookie_file(cookie_file: PathBuf) -> Result<Self, RpcCredsError> {
        let username = COOKIE_USERNAME.to_owned();
        let password = gen_password(&mut make_true_rng(), COOKIE_PASSWORD_LEN);
        let cookie = format!("{username}:{password}");

        write_file_atomically(&cookie_file, &cookie)
            .map_err(|e| RpcCredsError::CookieFileIoError(cookie_file.clone(), e))?;

        Ok(Self {
            username,
            password,
            cookie_file: Some(cookie_file),
        })
    }

    pub fn basic(
        username: impl AsRef<str>,
        password: impl AsRef<str>,
    ) -> Result<Self, RpcCredsError> {
        utils::ensure!(
            username.as_ref().find(':').is_none(),
            RpcCredsError::InvalidSymbolsInUsername(':')
        );
        Ok(Self {
            username: username.as_ref().to_owned(),
            password: password.as_ref().to_owned(),
            cookie_file: None,
        })
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn password(&self) -> &str {
        &self.password
    }
}

impl Drop for RpcCreds {
    fn drop(&mut self) {
        if let Some(cookie_file) = &self.cookie_file {
            let res = std::fs::remove_file(cookie_file);
            if let Err(e) = res {
                log::error!("removing cookie file {cookie_file:?} failed: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mintlayer_rpc_creds_test_{}_{}",
            std::process::id(),
            name
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn cookie_file_replaces_stale_content_and_avoids_predictable_temp_name() {
        let dir = make_temp_dir("stale_content");
        let cookie_path = dir.join("cookie");

        // A pre-existing longer file must be fully replaced, not partially overwritten
        std::fs::write(&cookie_path, "stale_user:stale_password_that_is_long").unwrap();

        let creds = RpcCreds::cookie_file(cookie_path.clone()).unwrap();
        let content = std::fs::read_to_string(&cookie_path).unwrap();
        assert_eq!(content, format!("{}:{}", COOKIE_USERNAME, creds.password()));
        assert_eq!(creds.username(), COOKIE_USERNAME);
        assert_eq!(creds.password().len(), COOKIE_PASSWORD_LEN);

        // The previously predictable "<file>.tmp" name must not be used anymore
        assert!(!cookie_path.with_extension("tmp").exists());

        // Dropping the creds removes the cookie file
        drop(creds);
        assert!(!cookie_path.exists());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cookie_file_is_recreated_on_every_run() {
        let dir = make_temp_dir("recreation");
        let cookie_path = dir.join("cookie");

        let first_password = {
            let creds = RpcCreds::cookie_file(cookie_path.clone()).unwrap();
            std::fs::read_to_string(&cookie_path).unwrap();
            creds.password().to_owned()
        };
        let second_password = {
            let creds = RpcCreds::cookie_file(cookie_path.clone()).unwrap();
            creds.password().to_owned()
        };
        assert_ne!(first_password, second_password);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cookie_file_is_only_readable_by_the_owner() {
        use std::os::unix::fs::PermissionsExt;

        let dir = make_temp_dir("permissions");
        let cookie_path = dir.join("cookie");

        {
            let _creds = RpcCreds::cookie_file(cookie_path.clone()).unwrap();
            let mode = std::fs::metadata(&cookie_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
