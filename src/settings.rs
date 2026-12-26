//! Preferences, stored per user in %APPDATA%\Droplock.

use crate::crypto::{Kdf, hex, random, unhex};
use crate::vault::Options;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const MAX_RECENT: usize = 12;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub options: Options,
    pub recent: Vec<PathBuf>,
    /// Keep the window out of screenshots, screen sharing and Recall.
    pub hide_window: bool,
    /// Close an open virtual drive when the screen is locked.
    pub lock_with_screen: bool,
    /// Close an open virtual drive after this many idle minutes; 0 is never.
    pub idle_minutes: u32,
    login: Option<Login>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            options: Options::default(),
            recent: Vec::new(),
            hide_window: true,
            lock_with_screen: true,
            idle_minutes: 15,
            login: None,
        }
    }
}

/// Remembers the newest state of every vault seen on this computer. Returns
/// true if this one is older, so somebody put an old copy back.
pub fn is_older_than_seen(id: &str, generation: u64) -> bool {
    static ONE_AT_A_TIME: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
    let _guard = ONE_AT_A_TIME.lock();
    let Some(file) = file("seen.json") else { return false };
    let mut seen: std::collections::BTreeMap<String, u64> =
        fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let last = seen.insert(id.to_owned(), generation);
    if last != Some(generation) {
        // Without this file only the warning is lost.
        let _ = fs::create_dir_all(file.parent().expect("the file is inside a directory"));
        let _ = serde_json::to_vec(&seen).map(|b| fs::write(&file, b));
    }
    last.is_some_and(|last| generation < last)
}

/// The optional password for starting Droplock itself.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Login {
    kdf: Kdf,
    salt: String,
    check: String,
}

fn file(name: &str) -> Option<PathBuf> {
    Some(Path::new(&std::env::var_os("APPDATA")?).join("Droplock").join(name))
}

impl Settings {
    pub fn load() -> Settings {
        file("settings.json").and_then(|f| fs::read(f).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self) -> io::Result<()> {
        let file = file("settings.json").ok_or_else(|| io::Error::other("the user profile was not found"))?;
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
