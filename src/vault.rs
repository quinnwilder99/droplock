//! A vault is the hidden `.droplock` directory inside a protected folder.
//!
//! ```text
//! .droplock/
//!   vault.json      wrapped keys, password hint (public, contains no secrets)
//!   vault.bak       copy of vault.json
//!   index           encrypted directory tree
//!   index.bak       copy of index
//!   index.next      only while the master key is being changed
//!   data/ab/ab12…   encrypted file contents
//! ```
//!
//! While working, a readable file on its way in or out is called
//! `.droplock-ab12….tmp`, next to its final place: Windows renames files within
//! a directory many times faster than it moves them to another one.
//!
//! The rule that keeps data safe: at every moment, each file exists completely
//! either as plaintext or as a flushed and verified encrypted copy that a
//! flushed index refers to. An original is removed only after that, and an
//! encrypted copy is removed only after the plaintext is flushed. Pulling the
//! plug at any point leaves a folder that can be finished or undone.

use crate::blob;
use crate::crypto::{Kdf, Key, RecoveryKey, hex, random, unhex};
use crate::error::{Context, Error, Result};
use crate::platform::{self, Disk};
use crate::tree::{ATTR_READONLY, FileData, Kind, Meta, NodeId, ROOT, Tree};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};

pub const VAULT_DIR: &str = ".droplock";
pub const PROGRAM: &str = "Droplock.exe";
const WORK_PREFIX: &str = ".droplock-";
const SIGN_FILE: &str = "desktop.ini";
const SIGN_MARK: &str = "[Droplock]";
/// Version 1 had no generation number and no padding.
const INDEX_V1: &[u8] = b"DLIX\x01";
const INDEX_V2: &[u8] = b"DLIX\x02";
const FOLDER_ICON: &[u8] = include_bytes!("../assets/folder.ico");
/// Sizes far beyond what Droplock writes, against planted files.
const MAX_HEADER: u64 = 1024 * 1024;
const MAX_INDEX: u64 = 1024 * 1024 * 1024;
/// Space kept free so that the index can always be written.
const MARGIN: u64 = 32 * 1024 * 1024;

// --- Header ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Locked,
    /// Temporarily unlocked: the files are out, the password is remembered.
    Open,
    /// Work was started and not finished.
    Busy,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Header {
    format: String,
    version: u32,
    id: String,
    pub state: State,
    pub hint: String,
    kdf: Kdf,
    salt: String,
    password_slot: String,
    recovery_slot: Option<String>,
    /// The recovery key's wrapping key, readable only with the password. Lets
    /// each lock use a new master key without asking for the recovery key.
    #[serde(default)]
    recovery_escrow: Option<String>,
    /// Proves that nobody edited this file.
    #[serde(default)]
    mac: Option<String>,
    pub options: Options,
    /// Whether we created these, and so may remove them again.
    placed_program: bool,
    folder_attrs: Option<u32>,
}

/// How a folder is protected. Chosen when it is locked and then kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Options {
    /// Overwrite originals before deleting them.
    pub shred: bool,
    /// Copy Droplock into the folder so it can be opened anywhere.
    pub place_program: bool,
    /// Show a padlock icon on the folder.
    pub sign: bool,
    /// Stop the encrypted data from being deleted by accident.
    pub guard: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options { shred: true, place_program: true, sign: true, guard: true }
    }
}

impl Header {
    fn slot_aad(&self, slot: &str) -> Vec<u8> {
        let k = &self.kdf;
        let (m, t, p) = (k.memory_kib, k.passes, k.lanes);
        format!("droplock/v1/{slot}/{}/{m}/{t}/{p}/{}", self.id, self.salt).into_bytes()
    }

    fn load(dir: &Path) -> Result<Header> {
        let read = |name| -> Option<Header> {
            let h: Header = serde_json::from_slice(&platform::read_limited(&dir.join(name), MAX_HEADER).ok()?).ok()?;
            (h.format == "droplock").then_some(h)
        };
        let h = read("vault.json")
            .or_else(|| read("vault.bak"))
            .ok_or_else(|| Error::Damaged("vault.json is missing or unreadable".into()))?;
        if h.version > 2 {
            return Err(Error::Other("This folder was protected by a newer version of Droplock.".into()));
        }
        Ok(h)
    }

    /// Everything the MAC covers.
    fn mac_input(&self) -> Vec<u8> {
        serde_json::to_vec(&Header { mac: None, ..self.clone() }).expect("the header always serializes")
    }

    fn is_authentic(&self, master: &Key) -> bool {
        let mac = self.mac.as_deref().and_then(unhex);
        mac.is_some_and(|mac| master.derive("header", &[]).open(&self.mac_input(), &mac).is_some())
    }

    fn save(&mut self, dir: &Path, master: &Key) -> Result<()> {
        self.version = 2;
        self.mac = Some(hex(&master.derive("header", &[]).seal(&self.mac_input(), b"")));
        let bytes = serde_json::to_vec_pretty(self).expect("the header always serializes");
        for name in ["vault.json", "vault.bak"] {
            write_atomic(&dir.join(name), &bytes).context(|| format!("write {name}"))?;
        }
        Ok(())
    }

    fn recovery_aad(&self) -> Vec<u8> {
        format!("droplock/v1/recovery/{}", self.id).into_bytes()
    }

    /// Derives a wrapping key from a new password, with a new salt.
    fn new_password(&mut self, password: &str) -> Result<Key> {
        self.salt = hex(&random::<16>());
        Ok(self.kdf.derive(password, &unhex(&self.salt).expect("just encoded"))?.pinned())
    }

    /// Wraps the master key for the password and, if given, the recovery key.
    fn wrap(&mut self, master: &Key, kek: &Key, recovery: Option<&Key>) {
        self.password_slot = hex(&kek.seal(&self.slot_aad("password"), master.bytes()));
        self.recovery_slot = recovery.map(|r| hex(&r.seal(&self.recovery_aad(), master.bytes())));
        self.recovery_escrow = recovery.map(|r| hex(&kek.seal(&self.slot_aad("escrow"), r.bytes())));
    }
}

/// The keys that open a vault.
struct Keys {
    master: Key,
    /// Known when it was opened with the password.
    password: Option<Key>,
    /// Known when opened with the recovery key, or through the escrow.
    recovery: Option<Key>,
}

/// Makes sure the vault's own directories are real ones. In a folder that
/// somebody else prepared they could be links to the user's documents, and
/// cleaning up would then delete those.
fn check_layout(dir: &Path) -> Result<()> {
    let bad =
        || Err(Error::Damaged("its data folder contains links to other places, which Droplock never makes".into()));
    let read = |e: io::Error| Error::Io { what: "read the protected data folder".into(), source: e };
    if !fs::symlink_metadata(dir).map_err(read)?.is_dir() {
        return bad();
    }
    let mut stack = vec![dir.to_owned()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).map_err(read)? {
            let e = e.map_err(read)?;
            let kind = e.file_type().map_err(read)?;
            if kind.is_symlink() {
                return bad();
            }
            if kind.is_dir() {
                stack.push(e.path());
            }
        }
    }
    Ok(())
}

/// The names Droplock gives to data files: 32 hexadecimal digits.
fn is_blob_name(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_some_and(|n| n.len() == 32 && unhex(n).is_some())
}

/// What a readable file is called while it is being restored or destroyed. If
/// its blob is still in the index, such a file is not needed and can be deleted.
fn work_name(blob: &[u8; 16]) -> String {
    format!("{WORK_PREFIX}{}.tmp", hex(blob))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("new");
    let mut f = create_fresh(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    platform::move_replace(&tmp, path)
}

/// Creates a file that did not exist, so that nothing is written through a
/// link that somebody left under this name.
fn create_fresh(path: &Path) -> io::Result<File> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    File::options().write(true).create_new(true).open(path)
}

/// What can be learned about a folder without its password.
pub fn inspect(folder: &Path) -> Result<Option<Header>> {
    let dir = folder.join(VAULT_DIR);
    if !dir.is_dir() || is_unused(&dir) { Ok(None) } else { Header::load(&dir).map(Some) }
}

/// Whether a vault was never finished, because the disk failed or the power
/// went out while it was being created. The header is saved before the first
/// file is encrypted, so without one there is nothing in it.
fn is_unused(dir: &Path) -> bool {
    let missing = |name| fs::symlink_metadata(dir.join(name)).is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
    ["vault.json", "vault.bak", "data"].into_iter().all(missing)
}

impl Header {
    pub fn has_recovery(&self) -> bool {
        self.recovery_slot.is_some()
    }
}

/// Forgets the password of a folder that is unlocked, so that a new one can be
/// chosen. Needs no password, because every file is readable already. Refuses
/// if any encrypted data is left.
pub fn forget_password(folder: &Path) -> Result<()> {
    let root = canonical(folder)?;
    let dir = root.join(VAULT_DIR);
    check_layout(&dir)?;
    let lock = take_lock(&dir)?;
    let shards = || fs::read_dir(dir.join("data")).into_iter().flatten().flatten();
    let has_data = shards().any(|s| fs::read_dir(s.path()).map_or(true, |mut d| d.next().is_some()));
    if Header::load(&dir)?.state != State::Open || has_data {
        return Err(Error::Other("This folder still holds encrypted files, so its password is needed.".into()));
    }
    if platform::can_guard(&root) {
        platform::set_guard(&dir, false).context(|| "unlock the protected data folder".into())?;
    }
    drop(lock);
    fs::remove_dir_all(&dir).context(|| "remove the old password".into())
}

// --- Progress and results --------------------------------------------------

/// Shared with the window while work is running.
#[derive(Default)]
pub struct Progress {
    pub total_bytes: AtomicU64,
    pub done_bytes: AtomicU64,
    pub total_files: AtomicU64,
    pub done_files: AtomicU64,
    pub cancel: AtomicBool,
}

impl Progress {
    fn begin(&self, files: u64, bytes: u64) {
        self.done_bytes.store(0, Relaxed);
        self.done_files.store(0, Relaxed);
        self.total_bytes.store(bytes, Relaxed);
        self.total_files.store(files, Relaxed);
    }

    fn check(&self) -> io::Result<()> {
        if self.cancel.load(Relaxed) { Err(io::Error::other(Cancelled)) } else { Ok(()) }
    }

    fn tick(&self, bytes: u64) -> io::Result<()> {
        self.done_bytes.fetch_add(bytes, Relaxed);
        self.check()
    }
}

#[derive(Debug)]
struct Cancelled;
impl std::error::Error for Cancelled {}
impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "stopped")
    }
}

fn is_cancel(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|e| e.is::<Cancelled>())
}

#[derive(Debug, Default)]
pub struct Report {
    pub files: u64,
    pub bytes: u64,
    /// Files that could not be processed and stayed as they were.
    pub problems: Vec<(PathBuf, String)>,
    /// Things worth knowing that are not failures.
    pub notes: Vec<String>,
}

// --- Scanning --------------------------------------------------------------

#[derive(Debug)]
struct FoundFile {
    path: PathBuf,
    parts: Vec<String>,
    size: u64,
    meta: Meta,
}

#[derive(Debug, Default)]
pub struct Scan {
    files: Vec<FoundFile>,
    dirs: Vec<(PathBuf, Vec<String>, Meta)>,
    links: Vec<PathBuf>,
    problems: Vec<(PathBuf, String)>,
}

impl Scan {
    pub fn count(&self) -> usize {
        self.files.len()
    }
    pub fn bytes(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }
    /// Links are left alone: following them would encrypt files elsewhere.
    pub fn links(&self) -> usize {
        self.links.len()
    }
}

fn is_our_sign(path: &Path) -> bool {
    platform::read_limited(path, MAX_HEADER).is_ok_and(|b| String::from_utf8_lossy(&b).contains(SIGN_MARK))
}

/// Lists everything in `folder` that is not protected yet.
pub fn scan(folder: &Path) -> Result<Scan> {
    let root = canonical(folder)?;
    let running = std::env::current_exe().and_then(|p| platform::real_path(&p)).ok();
    let mut scan = Scan::default();
    let mut stack = vec![(root.clone(), Vec::<String>::new())];
    while let Some((dir, parts)) = stack.pop() {
        let entries = fs::read_dir(&dir).context(|| format!("read {}", platform::display_path(&dir).display()))?;
        let mut names = HashSet::new();
        for entry in entries {
            let entry = entry.context(|| format!("read {}", platform::display_path(&dir).display()))?;
            let path = entry.path();
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                scan.problems.push((path, "its name is not valid text".into()));
                continue;
            };
            let is = |other: &str| name.eq_ignore_ascii_case(other);
            if is(VAULT_DIR) {
                if parts.is_empty() {
                    continue;
                }
                return Err(Error::Other(format!(
                    "{} is already protected. Unlock it completely before protecting the folder around it.",
                    platform::display_path(&dir).display()
                )));
            }
            let at_root = parts.is_empty();
            if at_root && (is(PROGRAM) || (is(SIGN_FILE) && is_our_sign(&path))) {
                continue;
            }
            // Windows' own directories at the top of a drive.
            if at_root && root.parent().is_none() && (is("System Volume Information") || is("$RECYCLE.BIN")) {
                continue;
            }
            if running.as_deref() == Some(&path) {
                continue;
            }
            let md = match entry.metadata() {
                Ok(md) => md,
                Err(e) => {
                    scan.problems.push((path, e.to_string()));
                    continue;
                }
            };
            if md.file_type().is_symlink() {
                scan.links.push(path);
                continue;
            }
            if !crate::tree::is_safe_name(&name) || !names.insert(crate::tree::fold(&name)) {
                scan.problems.push((path, "its name cannot be stored safely".into()));
                continue;
            }
            let mut parts = parts.clone();
            parts.push(name);
            let meta = platform::meta(&md);
            if md.is_dir() {
                scan.dirs.push((path.clone(), parts.clone(), meta));
                stack.push((path, parts));
            } else {
                scan.files.push(FoundFile { path, parts, size: md.file_size(), meta });
            }
        }
    }
    Ok(scan)
}

fn canonical(folder: &Path) -> Result<PathBuf> {
    platform::real_path(folder).context(|| format!("open {}", folder.display()))
}

// --- Vault -----------------------------------------------------------------

pub struct Vault {
    root: PathBuf,
    pub(crate) dir: PathBuf,
    pub header: Header,
    pub(crate) master: Key,
    password_key: Option<Key>,
    recovery_key: Option<Key>,
    generation: AtomicU64,
    /// Things the user should know about the state of this vault.
    pub warnings: Vec<String>,
    pub(crate) tree: Tree,
    /// The main index was unreadable and its backup is in use.
    pub from_backup: bool,
    guarded: bool,
    disk: Disk,
    lock: File,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault").field("root", &self.root).finish_non_exhaustive()
    }
}

/// Holds the vault against other Droplock processes while it is open.
fn take_lock(dir: &Path) -> Result<File> {
    OpenOptions::new().write(true).create(true).truncate(false).share_mode(0).open(dir.join("lock")).map_err(
        |e| match e.raw_os_error() {
            Some(32) => Error::AlreadyOpen,
            _ => Error::Io { what: "open the protected folder for writing".into(), source: e },
        },
    )
}

impl Vault {
    /// Prepares a folder for protection. Does not touch its files yet.
    pub fn create(
        folder: &Path,
        password: &str,
        hint: &str,
        recovery: Option<&RecoveryKey>,
        options: Options,
        kdf: Kdf,
    ) -> Result<Vault> {
        let root = canonical(folder)?;
        if !root.is_dir() {
            return Err(Error::Other("Choose a folder, not a file.".into()));
        }
        if let Some(why) = platform::refuse_reason(&root) {
            return Err(Error::Other(why.into()));
        }
        if password.is_empty() {
            return Err(Error::Other("Enter a password.".into()));
        }
        if root.components().any(|c| c.as_os_str().eq_ignore_ascii_case(VAULT_DIR)) {
            return Err(Error::Other("This folder holds the encrypted data of a protected folder.".into()));
        }
        let master = Key::generate().pinned();
        let mut header = Header {
            format: "droplock".into(),
            version: 2,
            id: hex(&random::<16>()),
            state: State::Busy,
            hint: hint.trim().to_owned(),
            kdf,
            salt: String::new(),
            password_slot: String::new(),
            recovery_slot: None,
            recovery_escrow: None,
            mac: None,
            options,
            placed_program: false,
            folder_attrs: None,
        };
        let kek = header.new_password(password)?;
        let recovery = recovery.map(|r| r.wrapping_key(header.id.as_bytes()).pinned());
        header.wrap(&master, &kek, recovery.as_ref());

        let dir = root.join(VAULT_DIR);
        if dir.is_dir() && is_unused(&dir) {
            check_layout(&dir)?;
            fs::remove_dir_all(&dir).context(|| "remove an unfinished data folder".into())?;
        }
        fs::create_dir(&dir).context(|| "create the protected data folder".into())?;
        let build = || -> Result<Vault> {
            let lock = take_lock(&dir)?;
            platform::set_attrs(&dir, 0x2 | 0x4).context(|| "hide the protected data folder".into())?;
            let mut vault = Vault {
                root: root.clone(),
                dir: dir.clone(),
                header,
                master,
                password_key: Some(kek),
                recovery_key: recovery,
                generation: AtomicU64::new(0),
                warnings: Vec::new(),
                tree: Tree::default(),
                from_backup: false,
                guarded: false,
                disk: Disk::of(&root),
                lock,
            };
            vault.save_index(&vault.tree)?;
            vault.save_header()?;
            Ok(vault)
        };
        build().inspect_err(|_| {
            // Nothing was protected yet, so this holds only our own new files.
            let _ = fs::remove_dir_all(&dir);
        })
    }

    pub fn open(folder: &Path, password: &str) -> Result<Vault> {
        Self::open_with(folder, |h| {
            let salt = unhex(&h.salt).ok_or_else(|| Error::Damaged("the salt is unreadable".into()))?;
            let mut kek = h.kdf.derive(password, &salt)?.pinned();
            let master = unwrap(&kek, &h.slot_aad("password"), &h.password_slot).ok_or(Error::WrongPassword)?;
            let escrow = h.recovery_escrow.as_ref();
            let recovery = escrow.and_then(|slot| unwrap(&kek, &h.slot_aad("escrow"), slot));
            if h.version == 1 {
                // Made by an older Droplock: move to the stronger password
                // function. It takes effect the next time the header is saved.
                h.kdf = Kdf::DEFAULT;
                kek = h.new_password(password)?;
                h.password_slot = hex(&kek.seal(&h.slot_aad("password"), master.bytes()));
            }
            Ok(Keys { master, password: Some(kek), recovery })
        })
    }

    pub fn open_with_recovery(folder: &Path, key: &RecoveryKey) -> Result<Vault> {
        Self::open_with(folder, |h| {
            let slot = h.recovery_slot.as_ref().ok_or(Error::WrongRecoveryKey)?;
            let kek = key.wrapping_key(h.id.as_bytes()).pinned();
            let master = unwrap(&kek, &h.recovery_aad(), slot).ok_or(Error::WrongRecoveryKey)?;
            Ok(Keys { master, password: None, recovery: Some(kek) })
        })
    }

    fn open_with(folder: &Path, unlock: impl FnOnce(&mut Header) -> Result<Keys>) -> Result<Vault> {
        let root = canonical(folder)?;
        let dir = root.join(VAULT_DIR);
        check_layout(&dir)?;
        let lock = take_lock(&dir)?;
        let loaded = Header::load(&dir)?;
        let mut header = loaded.clone();
        let keys = unlock(&mut header)?;
        let master = keys.master.pinned();

        let mut newest_format = false;
        let mut load = |name: &str| -> Result<(u64, Tree)> {
            let bytes =
                platform::read_limited(&dir.join(name), MAX_INDEX).context(|| format!("read the {name} file"))?;
            let v2 = bytes.starts_with(INDEX_V2);
            let sealed = bytes
                .strip_prefix(if v2 { INDEX_V2 } else { INDEX_V1 })
                .ok_or_else(|| Error::Damaged(format!("the {name} file is not recognised")))?;
            let plain = master
                .derive(if v2 { "index2" } else { "index" }, &[])
                .open(header.id.as_bytes(), sealed)
                .ok_or_else(|| Error::Damaged(format!("the {name} file was altered")))?;
            if !v2 {
                return Ok((0, Tree::from_bytes(&plain)?));
            }
            newest_format = true;
            let number = |at: usize| Some(u64::from_le_bytes(plain.get(at..at + 8)?.try_into().ok()?));
            let body = |len: u64| plain.get(16..16usize.checked_add(usize::try_from(len).ok()?)?);
            let parsed = number(0).zip(number(8).and_then(body));
            let (generation, body) = parsed.ok_or_else(|| Error::Damaged("the index is unreadable".into()))?;
            Ok((generation, Tree::from_bytes(body)?))
        };
        // "index.next" exists only if a key change was interrupted.
        let mut from_backup = false;
        let mut damaged = false;
        let (generation, tree) = load("index").or_else(|e| {
            from_backup = true;
            load("index.bak").inspect(|_| damaged = true).or_else(|_| load("index.next")).map_err(|_| e)
        })?;

        let mut warnings = Vec::new();
        // The state only says what was going on and may be wrong. An old
        // header next to a new index means that the MAC was stripped.
        let authentic = if loaded.version >= 2 { loaded.is_authentic(&master) } else { !newest_format };
        if !authentic {
            header.options = Options::default();
            header.placed_program = false;
            header.folder_attrs = None;
            header.hint.clear();
            warnings.push(
                "Someone changed the settings stored with this folder. They were reset. Your files are not affected."
                    .into(),
            );
        }
        if damaged {
            warnings.push(
                "The list of files was damaged and a backup copy was used. Check that nothing is missing.".into(),
            );
        }
        let guarded = header.options.guard && platform::can_guard(&root);
        Ok(Vault {
            disk: Disk::of(&root),
            root,
            dir,
            header,
            master,
            password_key: keys.password,
            recovery_key: keys.recovery,
            generation: AtomicU64::new(generation),
            warnings,
            tree,
            from_backup,
            guarded,
            lock,
        })
    }

    /// Identifies this vault across sessions, together with [`Self::generation`].
    pub fn id(&self) -> &str {
        &self.header.id
    }

    /// Grows with every change. A smaller number than seen before means that
    /// the vault was replaced by an older copy of itself.
    pub fn generation(&self) -> u64 {
        self.generation.load(Relaxed)
    }

    pub fn folder(&self) -> PathBuf {
        platform::display_path(&self.root)
    }

    /// Number and size of the files currently encrypted.
    pub fn totals(&self) -> (u64, u64) {
        self.tree.totals()
    }

    pub(crate) fn data_dir(&self) -> PathBuf {
        self.dir.join("data")
    }

    /// Saves the index twice. Returns only when both copies are on disk.
    pub(crate) fn save_index(&self, tree: &Tree) -> Result<()> {
        self.write_index(tree, &self.master, &["index", "index.bak"])
    }

    fn write_index(&self, tree: &Tree, master: &Key, names: &[&str]) -> Result<()> {
        let generation = self.generation.fetch_add(1, Relaxed) + 1;
        let body = zeroize::Zeroizing::new(tree.to_bytes());
        let len = 16 + body.len();
        // Padded, so that its size does not tell how many files there are.
        let mut plain = zeroize::Zeroizing::new(Vec::with_capacity(blob::padded(len as u64) as usize));
        plain.extend(generation.to_le_bytes());
        plain.extend((body.len() as u64).to_le_bytes());
        plain.extend_from_slice(&body);
        plain.resize(blob::padded(len as u64) as usize, 0);
        let mut bytes = INDEX_V2.to_vec();
        bytes.extend(master.derive("index2", &[]).seal(self.header.id.as_bytes(), &plain));
        for name in names {
            write_atomic(&self.dir.join(name), &bytes).context(|| "save the encrypted index".into())?;
        }
        Ok(())
    }

    fn save_header(&mut self) -> Result<()> {
        self.header.save(&self.dir, &self.master)
    }

    /// Switches an empty vault to a new master key. Someone who once learned
    /// an old password and kept a copy of the old header can then no longer
    /// read what is locked from now on.
    fn renew_master(&mut self) -> Result<()> {
        let Some(kek) = &self.password_key else { return Ok(()) };
        if !self.tree.is_empty() || (self.header.recovery_slot.is_some() && self.recovery_key.is_none()) {
            return Ok(());
        }
        let master = Key::generate().pinned();
        // If this is interrupted, one of the two indexes fits the header.
        self.write_index(&self.tree, &master, &["index.next"])?;
        self.header.wrap(&master, kek, self.recovery_key.as_ref());
        self.master = master;
        self.save_header()?;
        self.save_index(&self.tree)?;
        fs::remove_file(self.dir.join("index.next")).context(|| "finish changing the key".into())
    }

    fn set_state(&mut self, state: State) -> Result<()> {
        if self.header.state != state {
            self.header.state = state;
            self.save_header()?;
        }
        Ok(())
    }

    /// Makes everything durable that was sent to the disk before, see
    /// [`Disk::settle`]. Saving the index has the same effect.
    fn flush_all(&self) -> io::Result<()> {
        self.lock.seek_write(&[0], 0)?;
        self.lock.sync_all()
    }

    /// Makes the vault writable and clears leftovers of interrupted work.
    pub(crate) fn begin_work(&mut self) -> Result<()> {
        if self.guarded {
            platform::set_guard(&self.dir, false).context(|| "unlock the protected data folder".into())?;
            self.guarded = false;
        }
        check_layout(&self.dir)?;
        self.clear_unfinished();
        // Where earlier versions kept such files.
        for name in ["trash", "tmp"] {
            let dir = self.dir.join(name);
            if let Ok(entries) = fs::read_dir(&dir) {
                for e in entries.flatten().filter(|e| is_blob_name(&e.file_name())) {
                    destroy(&e.path(), self.header.options.shred, self.disk);
                }
                let _ = fs::remove_dir(&dir);
            }
        }
        // After falling back to the older index, unknown blobs may be the only
        // copy of newer files, so they are kept.
        if !self.from_backup {
            let known: HashSet<String> = self.tree.files().map(|(_, _, f)| hex(&f.blob)).collect();
            for shard in fs::read_dir(self.data_dir()).into_iter().flatten().flatten() {
                for e in fs::read_dir(shard.path()).into_iter().flatten().flatten() {
                    let name = e.file_name();
                    if is_blob_name(&name) && !name.to_str().is_some_and(|n| known.contains(n)) {
                        let _ = fs::remove_file(e.path());
                    }
                }
            }
        }
        Ok(())
    }

    /// Deletes what interrupted work left between the user's files. The names
    /// contain random numbers from the index, so they can only be our own.
    fn clear_unfinished(&self) {
        let known: HashSet<String> = self.tree.files().map(|(_, _, f)| work_name(&f.blob)).collect();
        if known.is_empty() {
            return;
        }
        let mut paths: BTreeMap<NodeId, PathBuf> = BTreeMap::from([(ROOT, self.root.clone())]);
        for id in self.tree.dirs() {
            let node = self.tree.get(id).expect("listed above");
            // Not through links, and not where the directory does not exist.
            if let Some(path) = paths.get(&node.parent).map(|p| p.join(&node.name))
                && fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir())
            {
                paths.insert(id, path);
            }
        }
        for dir in paths.values() {
            for e in fs::read_dir(dir).into_iter().flatten().flatten() {
                if e.file_name().to_str().is_some_and(|n| known.contains(n)) {
                    destroy(&e.path(), self.header.options.shred, self.disk);
                }
            }
        }
    }

    /// Puts protection against deletion back.
    pub(crate) fn end_work(&mut self) {
        if self.header.options.guard && !self.guarded && platform::can_guard(&self.root) {
            self.guarded = platform::set_guard(&self.dir, true).is_ok();
        }
    }

    pub(crate) fn delete_blobs(&self, blobs: &[[u8; 16]]) {
        blobs.par_iter().for_each(|id| {
            let _ = fs::remove_file(blob::path(&self.data_dir(), id));
        });
    }

    /// Changes the password, and the recovery key if a new one is given.
    /// The data itself does not need to be encrypted again.
    pub fn change_password(
        &mut self,
        password: &str,
        hint: &str,
        recovery: Option<&RecoveryKey>,
        kdf: Kdf,
    ) -> Result<()> {
        if password.is_empty() {
            return Err(Error::Other("Enter a password.".into()));
        }
        let mut header = self.header.clone();
        header.kdf = kdf;
        let kek = header.new_password(password)?;
        header.hint = hint.trim().to_owned();
        let new_recovery = recovery.map(|r| r.wrapping_key(header.id.as_bytes()).pinned());
        let recovery = new_recovery.as_ref().or(self.recovery_key.as_ref());
        let old_slot = header.recovery_slot.clone();
        header.wrap(&self.master, &kek, recovery);
        if recovery.is_none() {
            // An older vault: its recovery key still works, but is not known here.
            header.recovery_slot = old_slot;
        }
        let guarded = self.guarded;
        if guarded {
            platform::set_guard(&self.dir, false).context(|| "unlock the protected data folder".into())?;
            self.guarded = false;
        }
        let saved = header.save(&self.dir, &self.master);
        if saved.is_ok() {
            self.header = header;
            self.password_key = Some(kek);
            self.recovery_key = new_recovery.or(self.recovery_key.take());
        }
        if guarded {
            self.end_work();
        }
        saved
    }

    /// Finds out whether every file could be restored, without changing
    /// anything or writing anything readable.
    pub fn check(&self, progress: &Progress) -> Result<Report> {
        let (count, bytes) = self.tree.totals();
        progress.begin(count, bytes);
        let files: Vec<(NodeId, &FileData)> = self.tree.files().map(|(id, _, f)| (id, f)).collect();
        let (data_dir, master) = (self.data_dir(), &self.master);
        let check = |(_, data): &(NodeId, &FileData)| {
            blob::check(&data_dir, master, data, |n| progress.tick(n))?;
            progress.done_files.fetch_add(1, Relaxed);
            Ok(())
        };
        let pool = self.disk.pool().context(|| "start the work".into())?;
        let results: Vec<io::Result<()>> = pool.install(|| each_file(&files, |(_, f)| f.size, check));
        let mut report = Report::default();
        for ((id, data), result) in files.iter().zip(results) {
            match result {
                Ok(()) => {
                    report.files += 1;
                    report.bytes += data.size;
                }
                Err(e) if is_cancel(&e) => return Err(Error::Cancelled),
                Err(e) => report.problems.push((self.tree.path(*id).iter().collect(), e.to_string())),
            }
        }
        Ok(report)
    }

    // --- Protecting --------------------------------------------------------

    /// Encrypts everything in the folder that is not encrypted yet.
    pub fn lock(&mut self, progress: &Progress) -> Result<Report> {
        self.disk.pool().context(|| "start the work".into())?.install(|| self.lock_all(progress))
    }

    fn lock_all(&mut self, progress: &Progress) -> Result<Report> {
        self.clear_unfinished();
        let scan = scan(&self.root)?;
        progress.begin(scan.count() as u64, scan.bytes());
        self.preflight(&scan)?;

        self.begin_work()?;
        self.set_state(State::Busy)?;
        self.renew_master()?;
        let result = self.lock_files(scan, progress).and_then(|report| {
            if report.problems.is_empty() {
                self.finish_locked()?;
            }
            Ok(report)
        });
        self.end_work();
        result
    }

    /// Finds problems before anything is changed.
    fn preflight(&self, scan: &Scan) -> Result<()> {
        let in_use: Vec<PathBuf> = scan
            .files
            .par_iter()
            .filter(|f| {
                // 32 and 33 are sharing and lock violations.
                platform::open_exclusive(&f.path).is_err_and(|e| matches!(e.raw_os_error(), Some(32 | 33)))
            })
            .map(|f| platform::display_path(&f.path))
            .collect();
        if !in_use.is_empty() {
            return Err(Error::InUse(in_use));
        }
        let largest = scan.files.iter().map(|f| f.size).max().unwrap_or(0);
        if blob::sealed_len(blob::padded(largest)) > u64::from(u32::MAX) && self.is_fat() {
            return Err(Error::Other(
                "This drive is formatted as FAT32, which cannot store the encrypted form of a file this close to 4 GB. \
                 Nothing was changed."
                    .into(),
            ));
        }
        self.need_space(blob::sealed_len(blob::padded(largest)))
    }

    fn is_fat(&self) -> bool {
        platform::file_system(&self.root).is_ok_and(|fs| fs.starts_with("FAT"))
    }

    fn need_space(&self, bytes: u64) -> Result<()> {
        let free = platform::disk_space(&self.root).context(|| "check free space".into())?.free;
        let needed = bytes + MARGIN;
        if free < needed { Err(Error::NoSpace { needed, free }) } else { Ok(()) }
    }

    /// How much to process before saving the index and removing the sources.
    fn batch_bytes(&self) -> u64 {
        let free = platform::disk_space(&self.root).map(|s| s.free).unwrap_or(0);
        (free.saturating_sub(MARGIN) / 2).min(4 << 30)
    }

    fn lock_files(&mut self, scan: Scan, progress: &Progress) -> Result<Report> {
        let mut report = Report { problems: scan.problems, ..Report::default() };
        if !scan.links.is_empty() {
            report.notes.push(format!(
                "{} link(s) to other places were left as they are. Only the link is visible, not what it points to.",
                scan.links.len()
            ));
        }
        for (path, parts, meta) in &scan.dirs {
            if let Err(why) = self.ensure_dir(parts, *meta) {
                report.problems.push((path.clone(), why.into()));
            }
        }

        let mut files = scan.files.as_slice();
        let mut hard_links = 0;
        while !files.is_empty() {
            if progress.cancel.load(Relaxed) {
                return Err(Error::Cancelled);
            }
            let (batch, rest) = take_batch(files, self.batch_bytes(), |f| f.size);
            files = rest;
            let (data_dir, master, disk) = (self.data_dir(), &self.master, self.disk);
            let sealed: Vec<io::Result<Sealed>> =
                each_file(batch, |f| f.size, |f| seal_file(&data_dir, master, f, disk, progress));

            let mut cancelled = false;
            let mut old_blobs = Vec::new();
            let mut done = Vec::new();
            for (file, result) in batch.iter().zip(sealed) {
                match result.map_err(|e| (is_cancel(&e), e.to_string())).and_then(|s| {
                    let old = self.put_file(file, &s).map_err(|why| (false, why.to_owned()))?;
                    Ok((s, old))
                }) {
                    Ok((s, old)) => {
                        old_blobs.extend(old);
                        done.push((file, s));
                    }
                    Err((true, _)) => cancelled = true,
                    Err((false, why)) => report.problems.push((platform::display_path(&file.path), why)),
                }
            }
            self.save_index(&self.tree)?;
            self.delete_blobs(&old_blobs);

            // The encrypted copies are safe now; the originals can go.
            let shred = self.header.options.shred;
            let taken: Vec<io::Result<Taken>> =
                done.par_iter().map(|(f, s)| take_original(f, s, shred && disk.direct)).collect();
            if shred && disk.together {
                // A power failure must never bring back an overwritten file
                // under its old name: it would pass for the newest version.
                self.flush_all().context(|| "finish moving the originals".into())?;
            }
            let removed = each_file(
                &taken.into_iter().map(Some).map(parking_lot::Mutex::new).zip(&done).collect::<Vec<_>>(),
                |(_, (f, _))| f.size,
                |(taken, _)| taken.lock().take().expect("used once").and_then(|t| t.destroy(shred, disk)),
            );
            let failed: Vec<_> = done.iter().zip(removed).filter_map(|((f, _), r)| r.err().map(|e| (f, e))).collect();
            for (f, e) in &failed {
                report.problems.push((
                    platform::display_path(&f.path),
                    format!("it was encrypted, but the readable original could not be removed ({e})"),
                ));
            }
            hard_links += done.iter().filter(|(_, s)| s.links > 1).count();
            report.files += (done.len() - failed.len()) as u64;
            report.bytes += done.iter().map(|(_, s)| s.data.size).sum::<u64>();
            if cancelled {
                return Err(Error::Cancelled);
            }
        }
        if hard_links > 0 {
            report.notes.push(format!(
                "{hard_links} file(s) also exist under another name outside this folder (hard links). \
                 Those other copies are not encrypted."
            ));
        }
        // Deepest first. Directories that still hold something stay.
        let mut dirs = scan.dirs;
        dirs.sort_by_key(|(_, parts, _)| std::cmp::Reverse(parts.len()));
        for (path, _, meta) in &dirs {
            if meta.attrs & ATTR_READONLY != 0 {
                let _ = platform::set_attrs(path, 0);
            }
            let _ = fs::remove_dir(path);
        }
        self.save_index(&self.tree)?;
        Ok(report)
    }

    fn ensure_dir(&mut self, parts: &[String], meta: Meta) -> std::result::Result<NodeId, &'static str> {
        let mut at = ROOT;
        for (i, name) in parts.iter().enumerate() {
            let last = i + 1 == parts.len();
            at = match self.tree.child(at, name) {
                Some(id) => id,
                None => self
                    .tree
                    .insert(at, name, if last { meta } else { Meta::default() }, Kind::Dir(BTreeMap::new()))
                    .ok_or("its name is already used by a protected file")?,
            };
            if last && let Some(node) = self.tree.get_mut(at) {
                node.meta = meta;
            }
        }
        if self.tree.get(at).is_some_and(|n| n.is_dir()) {
            Ok(at)
        } else {
            Err("its name is already used by a protected file")
        }
    }

    /// Records an encrypted file. A readable file is always the newest version,
    /// so it replaces an existing entry, whose blob is returned.
    fn put_file(&mut self, file: &FoundFile, sealed: &Sealed) -> std::result::Result<Option<[u8; 16]>, &'static str> {
        let (name, parent) = file.parts.split_last().expect("a file has a name");
        let dir = self.tree.find(parent.iter().map(String::as_str)).ok_or("its folder could not be protected")?;
        let mut old = None;
        if let Some(id) = self.tree.child(dir, name) {
            if self.tree.get(id).is_none_or(|n| n.is_dir()) {
                return Err("its name is already used by a protected folder");
            }
            old = self.tree.remove(id).and_then(|n| n.file().map(|f| f.blob));
        }
        self.tree
            .insert(dir, name, file.meta, Kind::File(sealed.data.clone()))
            .ok_or("its name cannot be stored safely")?;
        Ok(old)
    }

    fn finish_locked(&mut self) -> Result<()> {
        if self.header.options.place_program {
            let target = self.root.join(PROGRAM);
            // The running copy may be in the folder under another name, such as
            // "Droplock (1).exe". One lock on the door is enough.
            // A copy that we put there earlier is replaced, so that it is never
            // older than the vault, nor one that somebody tampered with.
            if let Ok(exe) = std::env::current_exe()
                && (self.header.placed_program || fs::symlink_metadata(&target).is_err())
                && !exe.parent().and_then(|p| platform::real_path(p).ok()).is_some_and(|p| p == self.root)
            {
                let _ = fs::remove_file(&target);
                self.header.placed_program = fs::copy(exe, target).is_ok();
            }
        }
        if self.header.options.sign {
            let _ = self.place_sign();
        }
        self.header.state = State::Locked;
        self.save_header()?;
        platform::refresh_icon(&self.root);
        Ok(())
    }

    fn place_sign(&mut self) -> io::Result<()> {
        let ini = self.root.join(SIGN_FILE);
        if ini.exists() || self.root.parent().is_none() {
            return Ok(()); // Drives do not support folder icons.
        }
        create_fresh(&self.dir.join("folder.ico"))?.write_all(FOLDER_ICON)?;
        fs::write(
            &ini,
            format!(
                "[.ShellClassInfo]\r\nIconResource={VAULT_DIR}\\folder.ico,0\r\n\
                 InfoTip=Protected by Droplock\r\n{SIGN_MARK}\r\nSign=1\r\n"
            ),
        )?;
        platform::set_attrs(&ini, 0x2 | 0x4)?;
        // Explorer reads desktop.ini only in folders marked read-only.
        let attrs = platform::get_attrs(&self.root)?;
        if attrs & ATTR_READONLY == 0 {
            self.header.folder_attrs = Some(attrs);
            platform::set_attrs(&self.root, attrs | ATTR_READONLY)?;
        }
        Ok(())
    }

    fn remove_sign(&mut self) {
        let ini = self.root.join(SIGN_FILE);
        if is_our_sign(&ini) {
            let _ = platform::set_attrs(&ini, 0);
            let _ = fs::remove_file(&ini);
        }
        if let Some(attrs) = self.header.folder_attrs.take() {
            let _ = platform::set_attrs(&self.root, attrs);
        }
        platform::refresh_icon(&self.root);
    }

    // --- Unlocking ---------------------------------------------------------

    /// Decrypts everything back into the folder. The empty vault stays, so the
    /// folder can be locked again with the same password.
    pub fn unlock(&mut self, progress: &Progress) -> Result<Report> {
        self.disk.pool().context(|| "start the work".into())?.install(|| self.unlock_all(progress))
    }

    fn unlock_all(&mut self, progress: &Progress) -> Result<Report> {
        let (count, bytes) = self.tree.totals();
        progress.begin(count, bytes);
        let largest = self.tree.files().map(|(_, _, f)| f.size).max().unwrap_or(0);
        self.need_space(largest)?;
        self.begin_work()?;
        self.remove_sign();
        self.set_state(State::Busy)?;
        let report = self.unlock_files(progress)?;
        if report.problems.is_empty() {
            self.set_state(State::Open)?;
        }
        Ok(report)
    }

    fn unlock_files(&mut self, progress: &Progress) -> Result<Report> {
        let mut report = Report::default();
        let mut paths: BTreeMap<NodeId, PathBuf> = BTreeMap::from([(ROOT, self.root.clone())]);
        let dirs = self.tree.dirs();
        for id in &dirs {
            let node = self.tree.get(*id).expect("listed above");
            let parent = paths[&node.parent].clone();
            let mut path = parent.join(&node.name);
            if fs::symlink_metadata(&path).is_ok_and(|m| !m.is_dir()) {
                path = free_name(&parent, &node.name);
                report.notes.push(renamed_note(&path));
            }
            fs::create_dir_all(&path).context(|| format!("create {}", platform::display_path(&path).display()))?;
            paths.insert(*id, path);
        }

        let mut files: Vec<(NodeId, String, PathBuf, Meta, FileData)> = self
            .tree
            .files()
            .map(|(id, n, f)| (id, n.name.clone(), paths[&n.parent].clone(), n.meta, f.clone()))
            .collect();
        files.sort_by_key(|f| f.0);
        let mut files = files.as_slice();
        while !files.is_empty() {
            if progress.cancel.load(Relaxed) {
                return Err(Error::Cancelled);
            }
            let (batch, rest) = take_batch(files, self.batch_bytes(), |f| f.4.size);
            files = rest;
            let (data_dir, master, disk) = (self.data_dir(), &self.master, self.disk);
            let restored: Vec<io::Result<Restored>> = each_file(
                batch,
                |f| f.4.size,
                |(_, _, dir, meta, data)| restore_file(&data_dir, master, dir, meta, data, disk, progress),
            );
            // A power failure must never leave a file that is not complete under
            // its real name: it would pass for the newest version.
            if disk.together
                && let Err(e) = self.flush_all()
            {
                restored.into_par_iter().flatten().for_each(Restored::discard);
                return Err(e).context(|| "finish writing the files".into());
            }
            let results: Vec<io::Result<Placed>> = batch
                .par_iter()
                .zip(restored)
                .map(|((_, name, dir, meta, _), file)| place_file(file?, dir, name, meta, disk))
                .collect();
            let mut cancelled = false;
            let mut blobs = Vec::new();
            for ((id, name, dir, _, data), result) in batch.iter().zip(results) {
                match result {
                    Ok(placed) => {
                        if let Some(path) = placed.renamed {
                            report.notes.push(renamed_note(&path));
                        }
                        if placed.lost_streams {
                            report.notes.push(format!(
                                "{name}: extra data attached to this file was dropped because this drive cannot store it."
                            ));
                        }
                        self.tree.remove(*id);
                        blobs.push(data.blob);
                        report.files += 1;
                        report.bytes += data.size;
                    }
                    Err(e) if is_cancel(&e) => cancelled = true,
                    Err(e) => {
                        report.problems.push((platform::display_path(&dir.join(name)), e.to_string()));
                    }
                }
            }
            self.save_index(&self.tree)?;
            self.delete_blobs(&blobs);
            if cancelled {
                return Err(Error::Cancelled);
            }
        }
        // Deepest first, so writing children does not touch the parents again.
        for id in dirs.iter().rev() {
            let meta = self.tree.get(*id).expect("listed above").meta;
            let _ = platform::apply_meta(&paths[id], &meta);
            self.tree.remove(*id); // Fails if a damaged file is still inside.
        }
        self.save_index(&self.tree)?;
        Ok(report)
    }

    /// Ends protection for good. Only possible once every file is out.
    pub fn remove(mut self) -> Result<()> {
        if !self.tree.is_empty() {
            return Err(Error::Other("Some files are still encrypted, so the protection was kept.".into()));
        }
        self.begin_work()?;
        self.remove_sign();
        if self.header.placed_program {
            // Fails if this is the running program, which is fine.
            let _ = fs::remove_file(self.root.join(PROGRAM));
        }
        let dir = self.dir.clone();
        drop(self); // Releases the lock file.
        fs::remove_dir_all(&dir).context(|| "remove the empty protected data folder".into())
    }
}

fn unwrap(kek: &Key, aad: &[u8], slot: &str) -> Option<Key> {
    Key::from_slice(&kek.open(aad, &unhex(slot)?)?)
}

fn renamed_note(path: &Path) -> String {
    format!("Restored as {} because a different file already had its name.", platform::display_path(path).display())
}

/// Splits off the next files to process: at least one, at most `budget` bytes.
fn take_batch<T>(files: &[T], budget: u64, size: impl Fn(&T) -> u64) -> (&[T], &[T]) {
    const MAX_FILES: usize = 10_000;
    let mut sum = 0u64;
    let n = files
        .iter()
        .take(MAX_FILES)
        .take_while(|f| {
            sum += size(f);
            sum <= budget
        })
        .count();
    files.split_at(n.max(1))
}

/// Runs `work` for every file, in parallel. A large file keeps many cores busy
/// by itself, so only two of those run at once, next to the small ones. They
/// get threads of their own, whose parallel parts run in the global pool. In
/// the pool of the small files they would have to wait for all of those.
fn each_file<T: Sync, R: Send + Sync>(
    files: &[T],
    size: impl Fn(&T) -> u64 + Sync,
    work: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let results: Vec<OnceLock<R>> = files.iter().map(|_| OnceLock::new()).collect();
    let run = |i: usize| {
        let _ = results[i].set(work(&files[i]));
    };
    let (large, small): (Vec<usize>, Vec<usize>) = (0..files.len()).partition(|i| size(&files[*i]) >= blob::LARGE);
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..large.len().min(2) {
            s.spawn(|| {
                while let Some(i) = large.get(next.fetch_add(1, Relaxed)) {
                    run(*i);
                }
            });
        }
        small.par_iter().for_each(|i| run(*i));
    });
    results.into_iter().map(|r| r.into_inner().expect("every file was worked on")).collect()
}

struct Sealed {
    data: FileData,
    links: u32,
    modified: u64,
}

fn seal_file(data_dir: &Path, master: &Key, file: &FoundFile, disk: Disk, progress: &Progress) -> io::Result<Sealed> {
    progress.check()?;
    let src = platform::open_exclusive(&file.path)?;
    let modified = src.metadata()?.last_write_time();
    let streams = if platform::may_have_streams(&src) { platform::read_streams(&file.path)? } else { Vec::new() };
    let mut data = FileData { streams, ..FileData::empty() };
    data.size = blob::encrypt(data_dir, master, data.blob, &src, disk, |n| progress.tick(n))?;
    data.valid = data.size;
    progress.done_files.fetch_add(1, Relaxed);
    Ok(Sealed { data, links: platform::link_count(&src)?, modified })
}

/// An original that was renamed, see [`work_name`].
enum Taken {
    /// Still open, and nobody else can write to it.
    Open {
        file: File,
        path: PathBuf,
        size: u64,
        links: u32,
        direct: bool,
    },
    Moved(PathBuf),
}

impl Taken {
    fn destroy(self, shred: bool, disk: Disk) -> io::Result<()> {
        let path = match self {
            Taken::Open { file, path, size, links, direct } => {
                // Overwriting a hard link would destroy the copy under its other name.
                if shred && links == 1 && name_is_safe(&file, disk) {
                    let _ = platform::overwrite(&file, size, disk, direct);
                }
                let deleted = platform::delete_open(&file);
                drop(file);
                if deleted.is_err() {
                    let _ = fs::remove_file(&path);
                }
                path
            }
            Taken::Moved(path) => {
                destroy(&path, shred, disk);
                path
            }
        };
        if path.exists() { Err(io::Error::other("it could not be deleted")) } else { Ok(()) }
    }
}

/// Renames an original and makes sure that it is still the version
/// that was encrypted.
fn take_original(file: &FoundFile, sealed: &Sealed, direct: bool) -> io::Result<Taken> {
    const REPARSE_POINT: u32 = 0x400;
    let target = file.path.with_file_name(work_name(&sealed.data.blob));
    let same = |md: &fs::Metadata| md.last_write_time() == sealed.modified && md.file_size() == sealed.data.size;
    let direct = direct && sealed.data.size >= blob::LARGE;
    // Fails for example for read-only files. Those go the slower way below.
    if let Ok(open) = platform::open_to_discard(&file.path, direct)
        && let Ok(md) = open.metadata()
        && md.file_attributes() & REPARSE_POINT == 0
        && same(&md)
        && let Ok(links) = platform::link_count(&open)
        && platform::rename_open(&open, &target).is_ok()
    {
        return Ok(Taken::Open { file: open, path: target, size: sealed.data.size, links, direct });
    }
    platform::move_new(&file.path, &target)?;
    let md = fs::symlink_metadata(&target)?;
    if !same(&md) {
        platform::move_new(&target, &file.path)?;
        return Err(io::Error::other("it was changed by another program meanwhile"));
    }
    Ok(Taken::Moved(target))
}

/// Before a file is overwritten, its new name must be on the disk. After a
/// power failure it would otherwise be back under the old one, full of zeros.
/// Where many files can be flushed together, `lock_files` has done that.
fn name_is_safe(file: &File, disk: Disk) -> bool {
    disk.together || file.sync_all().is_ok()
}

fn destroy(path: &Path, shred: bool, disk: Disk) {
    let _ = platform::set_attrs(path, 0);
    // Overwriting a hard link would destroy the copy under its other name.
    let only_name = || File::open(path).and_then(|f| platform::link_count(&f)).is_ok_and(|n| n == 1);
    if shred
        && only_name()
        && let Ok(file) = File::options().write(true).open(path)
        && let Ok(md) = file.metadata()
        && name_is_safe(&file, disk)
    {
        let _ = platform::overwrite(&file, md.len(), disk, false);
    }
    let _ = fs::remove_file(path);
}

/// A complete file that still has its temporary name.
struct Restored {
    file: File,
    path: PathBuf,
    lost_streams: bool,
}

impl Restored {
    fn discard(self) {
        drop(self.file);
        discard(&self.path);
    }
}

fn discard(path: &Path) {
    let _ = platform::set_attrs(path, 0);
    let _ = fs::remove_file(path);
}

/// Decrypts a file next to its place. See [`Disk::settle`] for when it is
/// certain to be on disk.
fn restore_file(
    data_dir: &Path,
    master: &Key,
    dir: &Path,
    meta: &Meta,
    data: &FileData,
    disk: Disk,
    progress: &Progress,
) -> io::Result<Restored> {
    progress.check()?;
    let path = dir.join(work_name(&data.blob));
    let file = platform::create_movable(&path).or_else(|e| {
        if e.kind() != io::ErrorKind::AlreadyExists {
            return Err(e);
        }
        fs::remove_file(&path)?;
        platform::create_movable(&path)
    })?;
    let write = || {
        blob::decrypt(data_dir, master, data, &file, disk, |n| progress.tick(n))?;
        let lost_streams = data.streams.iter().any(|s| platform::write_stream(&path, s).is_err());
        platform::apply_meta_open(&file, meta)?;
        disk.settle(&file)?;
        Ok(lost_streams)
    };
    match write() {
        Ok(lost_streams) => {
            progress.done_files.fetch_add(1, Relaxed);
            Ok(Restored { file, path, lost_streams })
        }
        Err(e) => {
            drop(file);
            discard(&path);
            Err(e)
        }
    }
}

struct Placed {
    renamed: Option<PathBuf>,
    lost_streams: bool,
}

/// Gives a restored file its real name, without ever replacing another one.
fn place_file(restored: Restored, dir: &Path, name: &str, meta: &Meta, disk: Disk) -> io::Result<Placed> {
    let (file, lost_streams) = (&restored.file, restored.lost_streams);
    let place = || {
        let target = dir.join(name);
        let renamed = match platform::rename_open(file, &target) {
            Ok(()) => None,
            // 80 and 183: the name exists already.
            Err(e) if matches!(e.raw_os_error(), Some(80 | 183)) => {
                if same_contents(&restored.path, &target)? {
                    // Left over from an interrupted run.
                    platform::set_attrs(&target, meta.attrs)?;
                    return Ok(None);
                }
                let other = free_name(dir, name);
                platform::rename_open(file, &other)?;
                Some(other)
            }
            Err(e) => return Err(e),
        };
        // Moving a file sets its archive attribute, so this comes last.
        platform::apply_meta_open(file, meta)?;
        if !disk.together {
            file.sync_all()?; // Its new name, too, before the encrypted copy goes.
        }
        Ok(Some(renamed))
    };
    match place() {
        Ok(Some(renamed)) => Ok(Placed { renamed, lost_streams }),
        Ok(None) => {
            restored.discard();
            Ok(Placed { renamed: None, lost_streams })
        }
        Err(e) => {
            restored.discard();
            Err(e)
        }
    }
}

fn same_contents(a: &Path, b: &Path) -> io::Result<bool> {
    use std::io::Read;
    let (mut a, mut b) = (File::open(a)?, File::open(b)?);
    if !b.metadata()?.is_file() || a.metadata()?.len() != b.metadata()?.len() {
        return Ok(false);
    }
    let (mut x, mut y) = (vec![0; 1 << 16], vec![0; 1 << 16]);
    loop {
        let n = a.read(&mut x)?;
        if n == 0 {
            return Ok(true);
        }
        b.read_exact(&mut y[..n])?;
        if x[..n] != y[..n] {
            return Ok(false);
        }
    }
}

/// `report.txt` becomes `report (restored).txt`, then `report (restored 2).txt`.
fn free_name(dir: &Path, name: &str) -> PathBuf {
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name, ""),
    };
    (1..)
        .map(|i| match i {
            1 => dir.join(format!("{stem} (restored){ext}")),
            _ => dir.join(format!("{stem} (restored {i}){ext}")),
        })
        .find(|p| fs::symlink_metadata(p).is_err())
        .expect("some name is free")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stops the switch to a new master key after each of its steps.
    #[test]
    fn an_interrupted_key_change_can_always_be_opened() {
        let kdf = Kdf { memory_kib: 64, passes: 1, lanes: 1 };
        let plain = Options { shred: false, place_program: false, sign: false, guard: false };
        for steps in 0..=4 {
            let tmp = tempfile::tempdir().unwrap();
            let key = RecoveryKey::generate();
            let mut v = Vault::create(tmp.path(), "pw", "", Some(&key), plain, kdf).unwrap();
            let master = Key::generate();
            if steps >= 1 {
                v.write_index(&v.tree, &master, &["index.next"]).unwrap();
            }
            if steps >= 2 {
                let old = fs::read(v.dir.join("vault.json")).unwrap();
                v.header.wrap(&master, v.password_key.as_ref().unwrap(), v.recovery_key.as_ref());
                v.master = master;
                v.save_header().unwrap();
                if steps == 2 {
                    fs::write(v.dir.join("vault.bak"), old).unwrap();
                }
            }
            if steps >= 4 {
                v.write_index(&v.tree, &v.master, &["index"]).unwrap();
            }
            drop(v);
            let v = Vault::open_with_recovery(tmp.path(), &key).unwrap();
            assert!(v.warnings.is_empty(), "after step {steps}: {:?}", v.warnings);
            drop(v);
            let mut v = Vault::open(tmp.path(), "pw").unwrap();
            fs::write(tmp.path().join("a"), b"1").unwrap();
            v.lock(&Progress::default()).unwrap();
            assert_eq!(v.unlock(&Progress::default()).unwrap().files, 1);
        }
    }

    /// What a crash leaves behind must be removed, must not replace the good
    /// copy, and must not be confused with the user's own files.
    #[test]
    fn leftovers_of_a_crash_are_cleared() {
        for unlock_first in [false, true] {
            for shred in [false, true] {
                let tmp = tempfile::tempdir().unwrap();
                let root = tmp.path();
                fs::create_dir(root.join("sub")).unwrap();
                fs::write(root.join("sub").join("b.txt"), b"second").unwrap();
                let mut v = locked(root, "pw", b"first");
                v.header.options.shred = shred;
                v.set_state(State::Busy).unwrap();
                fs::create_dir(root.join("sub")).unwrap();
                let mut left = Vec::new();
                for (_, node, f) in v.tree.files() {
                    let dir = if node.name == "b.txt" { root.join("sub") } else { root.to_owned() };
                    left.push(dir.join(work_name(&f.blob)));
                }
                for path in &left {
                    fs::write(path, [0; 5]).unwrap(); // Overwritten already, or not complete yet.
                }
                let own = [root.join(work_name(&[7; 16])), root.join("sub").join(".droplock-notes.tmp")];
                for path in &own {
                    fs::write(path, b"the user's").unwrap();
                }
                drop(v);
                let mut v = Vault::open(root, "pw").unwrap();
                if !unlock_first {
                    let report = v.lock(&Progress::default()).unwrap();
                    assert_eq!((report.files, report.problems.len()), (2, 0));
                    assert_eq!(v.totals().0, 4);
                    assert!(!own[0].exists());
                }
                let report = v.unlock(&Progress::default()).unwrap();
                assert!(report.problems.is_empty() && report.notes.is_empty(), "{report:?}");
                assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"first");
                assert_eq!(fs::read(root.join("sub").join("b.txt")).unwrap(), b"second");
                assert!(left.iter().all(|p| !p.exists()));
                assert!(own.iter().all(|p| fs::read(p).unwrap() == b"the user's"));
                assert_eq!(fs::read_dir(root).unwrap().count(), 4);
            }
        }
    }

    fn locked(root: &Path, password: &str, secret: &[u8]) -> Vault {
        let kdf = Kdf { memory_kib: 64, passes: 1, lanes: 1 };
        let plain = Options { shred: false, place_program: false, sign: false, guard: false };
        fs::write(root.join("a.txt"), secret).unwrap();
        let mut v = Vault::create(root, password, "", None, plain, kdf).unwrap();
        v.lock(&Progress::default()).unwrap();
        v
    }

    /// An administrator can write any file. Here one puts parts of a folder
    /// locked with a known password into the victim's, in every combination.
    #[test]
    fn swapping_in_a_known_key_reveals_nothing() {
        let (victim, attacker) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        drop(locked(victim.path(), "secret password", b"victim's secret"));
        let theirs = locked(attacker.path(), "known", b"bait").header.clone();
        let dir = victim.path().join(VAULT_DIR);
        let own = Header::load(&dir).unwrap();
        for mask in 0u32..256 {
            let mut h = own.clone();
            let take = |bit: u32| mask >> bit & 1 == 1;
            if take(0) {
                h.id = theirs.id.clone();
            }
            if take(1) {
                h.salt = theirs.salt.clone();
            }
            if take(2) {
                h.password_slot = theirs.password_slot.clone();
            }
            if take(3) {
                h.mac = theirs.mac.clone();
            }
            if take(4) {
                h.state = State::Open;
            }
            if take(5) {
                h.version = 1;
            }
            if take(6) {
                h.recovery_slot = Some(theirs.password_slot.clone());
            }
            if take(7) {
                h.mac = None;
            }
            let bytes = serde_json::to_vec(&h).unwrap();
            for name in ["vault.json", "vault.bak"] {
                fs::write(dir.join(name), &bytes).unwrap();
            }
            for guess in ["known", "", "###################U#UB%U#"] {
                assert!(Vault::open(victim.path(), guess).is_err(), "combination {mask:08b} opened with {guess:?}");
            }
            assert!(Vault::open_with_recovery(victim.path(), &RecoveryKey::generate()).is_err());
        }
        // And the attacker's own list of files does not lead to the contents.
        for name in ["vault.json", "vault.bak", "index", "index.bak"] {
            fs::copy(attacker.path().join(VAULT_DIR).join(name), dir.join(name)).unwrap();
        }
        let mut v = Vault::open(victim.path(), "known").unwrap();
        let ids: Vec<_> = v.tree.files().map(|(id, ..)| id).collect();
        let blob = fs::read_dir(dir.join("data")).unwrap().flatten().next().unwrap().path();
        let blob = fs::read_dir(blob).unwrap().flatten().next().unwrap().file_name();
        v.tree.get_mut(ids[0]).unwrap().file_mut().unwrap().blob =
            unhex(blob.to_str().unwrap()).unwrap().try_into().unwrap();
        v.save_index(&v.tree).unwrap();
        let _ = v.unlock(&Progress::default());
        assert!(!victim.path().join("a.txt").exists(), "a file came out under the wrong key");
    }

    /// A prepared folder with a known password may contain any numbers.
    #[test]
    fn absurd_dates_and_sizes_are_survived() {
        for (created, modified, size) in [(u64::MAX, u64::MAX, None), (1, i64::MAX as u64, None), (0, 1, Some(1 << 60))]
        {
            let tmp = tempfile::tempdir().unwrap();
            let mut v = locked(tmp.path(), "pw", b"x");
            let id = v.tree.files().next().unwrap().0;
            let node = v.tree.get_mut(id).unwrap();
            node.meta = Meta::new(u32::MAX, created, modified);
            if let Some(size) = size {
                node.file_mut().unwrap().size = size;
            }
            v.save_index(&v.tree).unwrap();
            drop(v);
            let mut v = Vault::open(tmp.path(), "pw").unwrap();
            let result = v.unlock(&Progress::default());
            let failed = result.as_ref().map_or(true, |r| !r.problems.is_empty());
            assert_eq!(failed, size.is_some(), "{size:?}: {result:?}");
            assert_eq!(tmp.path().join("a.txt").exists(), size.is_none());
        }
    }
}
