//! Preferences, stored per user in %APPDATA%\Droplock.

use crate::crypto::{Kdf, hex, random, unhex};
use crate::platform;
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
    /// The file exists but cannot be read, so whether it asked for a password
    /// is unknown. Nothing is accepted then.
    #[serde(skip)]
    damaged: bool,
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
            damaged: false,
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
        file("settings.json").map(|f| Settings::load_from(&f)).unwrap_or_default()
    }

    /// Only a missing file means "no settings". Garbling the file must not get
    /// anybody past the password.
    fn load_from(file: &Path) -> Settings {
        match platform::read_limited(file, 1024 * 1024) {
            // A list would also be taken, and an empty one as "all defaults".
            Ok(bytes) if bytes.starts_with(b"{") => serde_json::from_slice(&bytes).ok(),
            Ok(_) => None,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Some(Settings::default()),
            Err(_) => None,
        }
        .unwrap_or_else(|| Settings { damaged: true, ..Settings::default() })
    }

    /// The settings file, if it is damaged.
    pub fn damaged(&self) -> Option<PathBuf> {
        if self.damaged { file("settings.json") } else { None }
    }

    pub fn save(&self) -> io::Result<()> {
        let file = file("settings.json").ok_or_else(|| io::Error::other("the user profile was not found"))?;
        fs::create_dir_all(file.parent().expect("the file is inside a directory"))?;
        // In one step, so that a crash cannot leave half a file.
        let new = file.with_extension("new");
        fs::write(&new, serde_json::to_vec_pretty(self)?)?;
        platform::move_replace(&new, &file)
    }

    pub fn remember(&mut self, folder: &Path) {
        self.recent.retain(|p| p != folder);
        self.recent.insert(0, folder.to_owned());
        self.recent.truncate(MAX_RECENT);
    }

    pub fn has_login(&self) -> bool {
        self.login.is_some() || self.damaged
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
        if self.damaged {
            return false;
        }
        let Some(login) = &self.login else { return true };
        let parts = unhex(&login.salt).zip(unhex(&login.check));
        parts.is_some_and(|(salt, check)| {
            login.kdf.derive(password, &salt).is_ok_and(|k| k.open(b"login", &check).is_some())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whatever is done to the file short of deleting it, the password stays
    /// necessary.
    #[test]
    fn garbling_the_settings_does_not_skip_the_password() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("settings.json");
        assert!(!Settings::load_from(&file).has_login());

        let (kdf, salt) = (Kdf { memory_kib: 64, passes: 1, lanes: 1 }, [7; 16]);
        let check = hex(&kdf.derive("right", &salt).unwrap().seal(b"login", b""));
        let login = Login { kdf, salt: hex(&salt), check: check.clone() };
        let good = serde_json::to_string(&Settings { login: Some(login), ..Settings::default() }).unwrap();
        for text in [
            String::new(),
            "{".into(),
            "null".into(),
            "[]".into(),
            good[..good.len() / 2].into(),
            good.replace("\"passes\":1", "\"passes\":\"1\""),
            good.replace("\"passes\":1", "\"passes\":0"),
            good.replace("\"passes\":1", "\"passes\":4000000000"),
            good.replace("\"memory_kib\":64", "\"memory_kib\":4000000000"),
            good.replace(&check, ""),
            good.replace(&check, &"00".repeat(28)),
            good.replace(&check, "é"),
            good.replace(&hex(&salt), ""),
            "x".repeat(2 * 1024 * 1024),
        ] {
            assert_ne!(text, good);
            fs::write(&file, &text).unwrap();
            let s = Settings::load_from(&file);
            let what = &text[..text.len().min(80)];
            assert!(s.has_login(), "no password asked: {what}");
            for try_ in ["right", "wrong", "", "\0", "' OR '1'='1", "###################U#UB%U#"] {
                assert!(!s.check_login(try_), "{try_:?} got in: {what}");
            }
        }
        fs::write(&file, &good).unwrap();
        let s = Settings::load_from(&file);
        assert!(s.check_login("right") && !s.check_login("wrong") && !s.check_login("right\0") && !s.check_login(""));
    }
}
