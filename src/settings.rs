//! Preferences, stored per user in %APPDATA%\Droplock.

use crate::crypto::{Kdf, hex, random, unhex};
use crate::vault::Options;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const MAX_RECENT: usize = 12;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub options: Options,
    pub recent: Vec<PathBuf>,
    login: Option<Login>,
}

/// The optional password for starting Droplock itself.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Login {
    kdf: Kdf,
    salt: String,
    check: String,
}

fn file() -> Option<PathBuf> {
    Some(Path::new(&std::env::var_os("APPDATA")?).join("Droplock").join("settings.json"))
}

impl Settings {
    pub fn load() -> Settings {
        file().and_then(|f| fs::read(f).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self) -> io::Result<()> {
        let file = file().ok_or_else(|| io::Error::other("the user profile was not found"))?;
        fs::create_dir_all(file.parent().expect("the file is inside a directory"))?;
        fs::write(file, serde_json::to_vec_pretty(self)?)
    }

    pub fn remember(&mut self, folder: &Path) {
        self.recent.retain(|p| p != folder);
        self.recent.insert(0, folder.to_owned());
        self.recent.truncate(MAX_RECENT);
    }

    pub fn has_login(&self) -> bool {
        self.login.is_some()
    }

    pub fn set_login(&mut self, password: Option<&str>) -> crate::error::Result<()> {
        self.login = match password {
            None => None,
            Some(p) => {
                let (kdf, salt) = (Kdf::DEFAULT, random::<16>());
                let check = hex(&kdf.derive(p, &salt)?.seal(b"login", b""));
                Some(Login { kdf, salt: hex(&salt), check })
            }
        };
        Ok(())
    }

    pub fn check_login(&self, password: &str) -> bool {
        let Some(login) = &self.login else { return true };
        let parts = unhex(&login.salt).zip(unhex(&login.check));
        parts.is_some_and(|(salt, check)| {
            login.kdf.derive(password, &salt).is_ok_and(|k| k.open(b"login", &check).is_some())
        })
    }
}
