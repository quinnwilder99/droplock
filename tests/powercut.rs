//! Simulated power cuts and disk failures.
//!
//! The test folder lies on a disk that exists only in memory. It records every
//! operation, so that afterwards the test can cut the power at any moment and
//! build what a real disk could contain then: everything that was flushed, and
//! any part of what was not. Droplock must get every file back from that.
//!
//! What a disk may lose depends on its file system:
//!
//! * NTFS keeps a journal. Names, sizes and deletions survive in their order, up
//!   to some moment after the last full flush. Contents survive if they were
//!   sent to the disk and a full flush followed.
//! * exFAT and FAT have none. Any change that was not flushed may be missing,
//!   while a later one is there. A flush covers one file with its name.
//!
//! Needs WinFsp and is skipped without it.
//!
//! This process provides the disk and must never use it itself. If it were
//! killed while waiting for its own answer, Windows would keep the drive, and
//! hang on it, until the next restart. All work on the disk is therefore done
//! by a second process, see [`child_process`].

#![cfg(feature = "drive")]

use droplock::crypto::Kdf;
use droplock::platform;
use droplock::vault::{self, Options, Progress, VAULT_DIR, Vault};
use parking_lot::Mutex;
use rayon::prelude::*;
use std::collections::{BTreeMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use windows::Win32::Foundation::*;
use winfsp::U16CStr;
use winfsp::filesystem::*;
use winfsp::host::{FileSystemHost, VolumeParams};

type FsResult<T> = winfsp::Result<T>;
type Id = u64;

const KDF: Kdf = Kdf { memory_kib: 64, passes: 1, lanes: 1 };
const PW: &str = "power cut";
const WRITE_THROUGH: u32 = 2;

// --- The disk --------------------------------------------------------------

#[derive(Clone, Debug)]
enum Op {
    Create {
        id: Id,
        parent: Id,
        name: String,
        dir: bool,
    },
    Attrs {
        id: Id,
        attrs: u32,
    },
    Size {
        id: Id,
        len: usize,
    },
    Write {
        id: Id,
        at: usize,
        data: Arc<Vec<u8>>,
    },
    Rename {
        id: Id,
        parent: Id,
        name: String,
        durable: bool,
    },
    Remove {
        id: Id,
    },
    /// `full` also completes everything that was sent to the disk before.
    Flush {
        id: Id,
        full: bool,
    },
}

#[derive(Clone, Debug, Default)]
struct Node {
    parent: Id,
    name: String,
    dir: bool,
    attrs: u32,
    created: u64,
    modified: u64,
    data: Vec<u8>,
}

/// Which operation fails, counted from now on.
#[derive(Clone, Copy, Debug)]
struct Fault {
    after: usize,
    /// Everything after it fails as well, as if the disk was unplugged.
    forever: bool,
    full: bool,
}

#[derive(Default)]
struct State {
    nodes: BTreeMap<Id, Node>,
    next: Id,
    log: Vec<Op>,
    fault: Option<Fault>,
    seen: usize,
}

impl State {
    fn child(&self, parent: Id, name: &str) -> Option<Id> {
        self.nodes
            .iter()
            .find(|(id, n)| **id != 0 && n.parent == parent && n.name.eq_ignore_ascii_case(name))
            .map(|(id, _)| *id)
    }

    fn find(&self, path: &str) -> Option<Id> {
        path.split('\\').filter(|p| !p.is_empty()).try_fold(0, |at, name| self.child(at, name))
    }

    /// The directory that is to contain `path`, and its last component.
    fn parent<'a>(&self, path: &'a str) -> FsResult<(Id, &'a str)> {
        let (dir, name) = path.rsplit_once('\\').ok_or(STATUS_OBJECT_NAME_INVALID)?;
        Ok((self.find(dir).ok_or(STATUS_OBJECT_PATH_NOT_FOUND)?, name))
    }

    fn may_fail(&mut self) -> FsResult<()> {
        self.seen += 1;
        match self.fault {
            Some(f) if self.seen == f.after || f.forever && self.seen > f.after => {
                Err(if f.full { STATUS_DISK_FULL } else { STATUS_IO_DEVICE_ERROR }.into())
            }
            _ => Ok(()),
        }
    }

    fn info(&self, id: Id, out: &mut FileInfo) -> FsResult<()> {
        let n = self.nodes.get(&id).ok_or(STATUS_FILE_DELETED)?;
        let attrs = n.attrs | if n.dir { 0x10 } else { 0 };
        out.file_attributes = if attrs == 0 { 0x80 } else { attrs };
        out.file_size = n.data.len() as u64;
        out.allocation_size = out.file_size.next_multiple_of(4096);
        out.creation_time = n.created;
        out.last_write_time = n.modified;
        out.last_access_time = n.modified;
        out.change_time = n.modified;
        out.index_number = id + 1;
        Ok(())
    }
}

/// Reports the name as stored, whatever case the caller used.
fn normalize(state: &State, mut id: Id, info: &mut OpenFileInfo) {
    let mut path = String::new();
    while id != 0 {
        path = format!("\\{}{path}", state.nodes[&id].name);
        id = state.nodes[&id].parent;
    }
    let path = if path.is_empty() { "\\".into() } else { path };
    info.set_normalized_name(&path.encode_utf16().collect::<Vec<u16>>(), None);
}

struct Handle {
    id: Id,
    write_through: bool,
    listing: DirBuffer,
}

struct Disk {
    state: Arc<Mutex<State>>,
    descriptor: Vec<u8>,
    journal: bool,
}

fn text(name: &U16CStr) -> FsResult<String> {
    name.to_string().map_err(|_| STATUS_OBJECT_NAME_INVALID.into())
}

impl Disk {
    fn descriptor(&self, out: Option<&mut [c_void]>) -> FsResult<u64> {
        if let Some(out) = out {
            if out.len() < self.descriptor.len() {
                return Err(STATUS_BUFFER_OVERFLOW.into());
            }
            // SAFETY: `out` is writable and was just checked to be long enough.
            unsafe {
                std::ptr::copy_nonoverlapping(self.descriptor.as_ptr(), out.as_mut_ptr().cast(), self.descriptor.len());
            }
        }
        Ok(self.descriptor.len() as u64)
    }
}

impl FileSystemContext for Disk {
    type FileContext = Handle;

    fn get_security_by_name(
        &self,
        name: &U16CStr,
        descriptor: Option<&mut [c_void]>,
        _reparse: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> FsResult<FileSecurity> {
        let (state, path) = (self.state.lock(), text(name)?);
        let Some(id) = state.find(&path) else {
            state.parent(&path)?;
            return Err(STATUS_OBJECT_NAME_NOT_FOUND.into());
        };
        let mut info = FileInfo::default();
        state.info(id, &mut info)?;
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: self.descriptor(descriptor)?,
            attributes: info.file_attributes,
        })
    }

    fn open(&self, name: &U16CStr, options: u32, _access: u32, info: &mut OpenFileInfo) -> FsResult<Handle> {
        let state = self.state.lock();
        let id = state.find(&text(name)?).ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
        state.info(id, info.as_mut())?;
        normalize(&state, id, info);
        Ok(Handle { id, write_through: options & WRITE_THROUGH != 0, listing: DirBuffer::new() })
    }

    fn close(&self, _handle: Handle) {}

    fn create(
        &self,
        name: &U16CStr,
        options: u32,
        _access: u32,
        attributes: u32,
        _security: Option<&[c_void]>,
        _allocation: u64,
        _extra: Option<&[u8]>,
        _reparse: bool,
        info: &mut OpenFileInfo,
    ) -> FsResult<Handle> {
        let (mut state, path) = (self.state.lock(), text(name)?);
        let (parent, leaf) = state.parent(&path)?;
        if state.child(parent, leaf).is_some() {
            return Err(STATUS_OBJECT_NAME_COLLISION.into());
        }
        state.may_fail()?;
        state.next += 1;
        let (id, dir, now) = (state.next, options & 1 != 0, platform::now_filetime());
        let node = Node {
            parent,
            name: leaf.into(),
            dir,
            attrs: attributes & 0x27,
            created: now,
            modified: now,
            data: Vec::new(),
        };
        state.log.push(Op::Create { id, parent, name: leaf.into(), dir });
        state.log.push(Op::Attrs { id, attrs: node.attrs });
        state.nodes.insert(id, node);
        state.info(id, info.as_mut())?;
        normalize(&state, id, info);
        Ok(Handle { id, write_through: options & WRITE_THROUGH != 0, listing: DirBuffer::new() })
    }

    fn overwrite(
        &self,
        h: &Handle,
        attributes: u32,
        _replace: bool,
        _allocation: u64,
        _extra: Option<&[u8]>,
        info: &mut FileInfo,
    ) -> FsResult<()> {
        let mut state = self.state.lock();
        state.may_fail()?;
        let n = state.nodes.get_mut(&h.id).ok_or(STATUS_FILE_DELETED)?;
        n.data.clear();
        n.attrs = attributes & 0x27;
        state.log.push(Op::Size { id: h.id, len: 0 });
        state.info(h.id, info)
    }

    fn cleanup(&self, h: &Handle, _name: Option<&U16CStr>, flags: u32) {
        if winfsp::constants::FspCleanupFlags::FspCleanupDelete.is_flagged(flags) {
            let mut state = self.state.lock();
            state.nodes.remove(&h.id);
            state.log.push(Op::Remove { id: h.id });
        }
    }

    fn flush(&self, h: Option<&Handle>, info: &mut FileInfo) -> FsResult<()> {
        let mut state = self.state.lock();
        state.may_fail()?;
        let Some(h) = h else { return Ok(()) };
        // Windows does not tell this disk how thorough a flush has to be. With
        // a journal, Droplock relies only on those of its own small files.
        let name = state.nodes.get(&h.id).ok_or(STATUS_FILE_DELETED)?.name.clone();
        let full = !self.journal || ["index.new", "vault.new", "lock"].contains(&name.as_str());
        state.log.push(Op::Flush { id: h.id, full });
        state.info(h.id, info)
    }

    fn get_file_info(&self, h: &Handle, info: &mut FileInfo) -> FsResult<()> {
        self.state.lock().info(h.id, info)
    }

    fn get_security(&self, _h: &Handle, out: Option<&mut [c_void]>) -> FsResult<u64> {
        self.descriptor(out)
    }

    fn read_directory(
        &self,
        h: &Handle,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> FsResult<u32> {
        if let Ok(lock) = h.listing.acquire(marker.is_none(), None) {
            let state = self.state.lock();
            for (id, n) in state.nodes.iter().filter(|(id, n)| **id != 0 && n.parent == h.id) {
                let mut entry: DirInfo = DirInfo::new();
                state.info(*id, entry.file_info_mut())?;
                entry.set_name(&n.name)?;
                lock.write(&mut entry)?;
            }
        }
        Ok(h.listing.read(marker, buffer))
    }

    fn rename(&self, h: &Handle, _old: &U16CStr, new: &U16CStr, replace: bool) -> FsResult<()> {
        let (mut state, path) = (self.state.lock(), text(new)?);
        let (parent, leaf) = state.parent(&path)?;
        let target = state.child(parent, leaf).filter(|t| *t != h.id);
        if target.is_some() && !replace {
            return Err(STATUS_OBJECT_NAME_COLLISION.into());
        }
        state.may_fail()?;
        // Replacing is one step in the log, too: see `Image::apply`.
        target.map(|t| state.nodes.remove(&t));
        let n = state.nodes.get_mut(&h.id).ok_or(STATUS_FILE_DELETED)?;
        (n.parent, n.name) = (parent, leaf.into());
        state.log.push(Op::Rename { id: h.id, parent, name: leaf.into(), durable: h.write_through });
        Ok(())
    }

    fn set_basic_info(
        &self,
        h: &Handle,
        attributes: u32,
        created: u64,
        _accessed: u64,
        written: u64,
        _changed: u64,
        info: &mut FileInfo,
    ) -> FsResult<()> {
        let mut state = self.state.lock();
        state.may_fail()?;
        let n = state.nodes.get_mut(&h.id).ok_or(STATUS_FILE_DELETED)?;
        if attributes != u32::MAX {
            n.attrs = attributes & 0x27;
        }
        n.created = if created == 0 { n.created } else { created };
        n.modified = if written == 0 { n.modified } else { written };
        let attrs = n.attrs;
        state.log.push(Op::Attrs { id: h.id, attrs });
        state.info(h.id, info)
    }

    fn set_delete(&self, h: &Handle, _name: &U16CStr, _delete: bool) -> FsResult<()> {
        let mut state = self.state.lock();
        if state.nodes.values().any(|n| n.parent == h.id && !n.name.is_empty()) {
            return Err(STATUS_DIRECTORY_NOT_EMPTY.into());
        }
        state.may_fail()
    }

    fn set_file_size(&self, h: &Handle, size: u64, allocation: bool, info: &mut FileInfo) -> FsResult<()> {
        let mut state = self.state.lock();
        let n = state.nodes.get_mut(&h.id).ok_or(STATUS_FILE_DELETED)?;
        if !allocation || (size as usize) < n.data.len() {
            n.data.resize(size as usize, 0);
            state.may_fail()?;
            state.log.push(Op::Size { id: h.id, len: size as usize });
        }
        state.info(h.id, info)
    }

    fn read(&self, h: &Handle, buffer: &mut [u8], offset: u64) -> FsResult<u32> {
        let mut state = self.state.lock();
        state.may_fail()?;
        let data = &state.nodes.get(&h.id).ok_or(STATUS_FILE_DELETED)?.data;
        let rest = data.get(offset as usize..).filter(|r| !r.is_empty()).ok_or(STATUS_END_OF_FILE)?;
        let n = rest.len().min(buffer.len());
        buffer[..n].copy_from_slice(&rest[..n]);
        Ok(n as u32)
    }

    fn write(
        &self,
        h: &Handle,
        data: &[u8],
        offset: u64,
        to_end: bool,
        constrained: bool,
        info: &mut FileInfo,
    ) -> FsResult<u32> {
        assert!(!constrained, "this disk must not be cached");
        let mut state = self.state.lock();
        state.may_fail()?;
        let n = state.nodes.get_mut(&h.id).ok_or(STATUS_FILE_DELETED)?;
        let at = if to_end { n.data.len() } else { offset as usize };
        n.data.resize(n.data.len().max(at + data.len()), 0);
        n.data[at..at + data.len()].copy_from_slice(data);
        n.modified = platform::now_filetime();
        state.log.push(Op::Write { id: h.id, at, data: Arc::new(data.to_vec()) });
        state.info(h.id, info)?;
        Ok(data.len() as u32)
    }

    fn get_volume_info(&self, info: &mut VolumeInfo) -> FsResult<()> {
        info.total_size = 1 << 40;
        info.free_size = 1 << 39;
        Ok(())
    }
}

struct Mounted {
    _host: FileSystemHost<Disk>,
    state: Arc<Mutex<State>>,
    letter: char,
    journal: bool,
    /// What has to come back in the end.
    wanted: Contents,
}

fn mount(journal: bool, large: bool) -> Mounted {
    // Tests run side by side and must not choose the same letter.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _guard = ONE_AT_A_TIME.lock();
    let state = Arc::new(Mutex::new(State::default()));
    let wanted = fill(&mut state.lock(), large);
    let mut params = VolumeParams::new();
    params
        .filesystem_name(if journal { "NTFS" } else { "exFAT" })
        .sector_size(512)
        .sectors_per_allocation_unit(8)
        .max_component_length(255)
        .volume_creation_time(platform::now_filetime())
        .volume_serial_number(1)
        .file_info_timeout(0)
        .case_preserved_names(true)
        .unicode_on_disk(true)
        .persistent_acls(true);
    let disk = Disk { state: state.clone(), descriptor: platform::private_descriptor().unwrap(), journal };
    let mut host: FileSystemHost<Disk> = FileSystemHost::new(params, disk).unwrap();
    let letter = platform::free_letters().pop().unwrap();
    host.mount(&format!("{letter}:")).unwrap();
    host.start().unwrap();
    Mounted { _host: host, state, letter, journal, wanted }
}

/// Creates the test files directly on the simulated disk, in `folder`.
fn fill(state: &mut State, large: bool) -> Contents {
    let mut add = |parent: Id, name: &str, dir: bool, data: Vec<u8>| {
        let id = state.nodes.len() as Id;
        let now = platform::now_filetime();
        state.nodes.insert(id, Node { parent, name: name.into(), dir, attrs: 0, created: now, modified: now, data });
        state.next = id;
        id
    };
    add(0, "", true, Vec::new());
    let folder = add(0, "folder", true, Vec::new());
    let sub = add(folder, "sub", true, Vec::new());
    let deeper = add(sub, "deeper", true, Vec::new());
    let mut rng = Rng(42);
    let sizes = [0, 1, 700, 5000, 65_536, 200_000, 3000, 12, 40_000];
    for (i, size) in sizes.into_iter().chain(large.then_some(8_500_000)).enumerate() {
        // Never zero, so that lost and overwritten contents are noticed.
        let data = (0..size).map(|_| 1 + rng.below(255) as u8).collect();
        add([folder, sub, deeper][i % 3], &format!("file {i}.bin"), false, data);
    }
    files_on(&state.nodes)
}

fn path_of(nodes: &BTreeMap<Id, Node>, id: Id) -> Option<PathBuf> {
    let n = nodes.get(&id)?;
    Some(if id == 0 { PathBuf::new() } else { path_of(nodes, n.parent)?.join(&n.name) })
}

/// The files in `folder` that are not Droplock's.
fn files_on(nodes: &BTreeMap<Id, Node>) -> Contents {
    let file = |(id, n): (&Id, &Node)| {
        let path = path_of(nodes, *id)?.strip_prefix("folder").ok()?.to_str()?.to_owned();
        (!n.dir && !path.starts_with(VAULT_DIR)).then(|| (path, n.data.clone()))
    };
    // The names of temporary files start in the same way as the vault's.
    let temporary = |(id, n): (&Id, &Node)| {
        let path = path_of(nodes, *id)?.strip_prefix("folder").ok()?.to_str()?.to_owned();
        n.name.ends_with(".tmp").then(|| (path, n.data.clone()))
    };
    nodes.iter().filter_map(file).chain(nodes.iter().filter_map(temporary)).collect()
}

// --- The process that uses the disk ----------------------------------------

/// Locks or unlocks the folder on the simulated disk. Creates the vault first
/// if there is none. Returns what went wrong, if anything did.
fn work_on(disk: &Mounted, lock: bool, shred: bool) -> Result<(), String> {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["child_process", "--exact", "--nocapture"])
        .env("DROPLOCK_DISK", format!(r"{}:\folder", disk.letter))
        .env("DROPLOCK_WORK", format!("{lock} {shred} {}", disk.journal))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let result = text.lines().find_map(|l| l.split_once("RESULT ")).map(|(_, r)| r.to_owned());
    match result.unwrap_or_else(|| format!("CRASHED {text} {}", String::from_utf8_lossy(&out.stderr))) {
        r if r == "done" => Ok(()),
        r => Err(r),
    }
}

#[test]
fn child_process() {
    let (Some(root), Ok(work)) = (std::env::var_os("DROPLOCK_DISK"), std::env::var("DROPLOCK_WORK")) else { return };
    let root = PathBuf::from(root);
    let [lock, shred, journal] = work.split(' ').map(|w| w == "true").collect::<Vec<_>>()[..] else { panic!() };
    let result = (|| {
        let options = Options { shred, place_program: false, sign: false, guard: false };
        let mut v = match Vault::open(&root, PW) {
            Err(_) if vault::inspect(&root).is_ok_and(|h| h.is_none()) => {
                Vault::create(&root, PW, "", None, options, KDF)?
            }
            r => r?,
        };
        if lock { v.lock(&Progress::default()) } else { v.unlock(&Progress::default()) }
    })();
    let text = match result {
        Ok(r) if r.problems.is_empty() => "done".into(),
        r => format!("{r:?}").replace(['\r', '\n'], " "),
    };
    // With a failing disk, its kind may be unknown. The slower way is used then.
    assert!(journal || !platform::Disk::of(&root).together);
    println!("\nRESULT {text}");
}

// --- What is left after a power cut ----------------------------------------

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % n
    }
}

/// One possible state of the disk after losing power once `log` was sent to it.
fn after_power_cut(start: &BTreeMap<Id, Node>, log: &[Op], journal: bool, rng: &mut Rng) -> BTreeMap<Id, Node> {
    // Which operations certainly reached the disk?
    let mut certain = vec![false; log.len()];
    let mut names_until = 0;
    if journal {
        let mut sent = HashSet::new();
        let mut pending = false;
        for (i, op) in log.iter().enumerate().rev() {
            match op {
                Op::Flush { full: true, id } => {
                    names_until = names_until.max(i);
                    pending = true;
                    sent.insert(*id);
                }
                Op::Flush { id, .. } if pending => drop(sent.insert(*id)),
                Op::Write { id, .. } => certain[i] = sent.contains(id),
                _ => certain[i] = i < names_until,
            }
        }
        // The journal is written now and then: all or nothing up to a moment.
        let until = names_until + rng.below(log.len() - names_until + 1);
        for (i, op) in log.iter().enumerate().take(until) {
            certain[i] |= !matches!(op, Op::Write { .. });
        }
    } else {
        // Also the directories above a flushed file are written.
        let mut parents: BTreeMap<Id, Id> = start.iter().map(|(id, n)| (*id, n.parent)).collect();
        for op in log {
            if let Op::Create { id, parent, .. } = op {
                parents.insert(*id, *parent);
            }
        }
        let mut flushed = HashSet::new();
        for (i, op) in log.iter().enumerate().rev() {
            match op {
                Op::Flush { id, .. } | Op::Rename { id, durable: true, .. } => {
                    let mut at = *id;
                    while flushed.insert(at) && at != 0 {
                        at = parents[&at];
                    }
                    certain[i] = true;
                }
                Op::Create { id, .. }
                | Op::Attrs { id, .. }
                | Op::Size { id, .. }
                | Op::Write { id, .. }
                | Op::Rename { id, .. }
                | Op::Remove { id } => certain[i] = flushed.contains(id),
            }
        }
    }
    // How much of the uncertain rest arrived differs from cut to cut.
    let luck = [0, 50, 90, 100][rng.below(4)];
    let mut nodes = start.clone();
    for (op, certain) in log.iter().zip(certain) {
        let arrives = certain || (!journal || matches!(op, Op::Write { .. })) && rng.below(100) < luck;
        match op {
            Op::Write { id, at, data } => {
                let Some(n) = nodes.get_mut(id) else { continue };
                // A sector is written whole or not at all; a longer write is not.
                let len = if arrives {
                    data.len()
                } else if rng.below(4) == 0 {
                    rng.below(data.len() / 512 + 1) * 512
                } else {
                    0
                };
                if arrives || rng.below(2) == 0 {
                    n.data.resize(n.data.len().max(at + data.len()), 0);
                }
                let end = n.data.len().min(at + len);
                if *at < end {
                    n.data[*at..end].copy_from_slice(&data[..end - at]);
                }
            }
            _ if !arrives => {}
            Op::Create { id, parent, name, dir } => {
                nodes.insert(*id, Node { parent: *parent, name: name.clone(), dir: *dir, ..Node::default() });
            }
            Op::Attrs { id, attrs } => drop(nodes.get_mut(id).map(|n| n.attrs = *attrs)),
            Op::Size { id, len } => drop(nodes.get_mut(id).map(|n| n.data.resize(*len, 0))),
            Op::Rename { id, parent, name, .. } => {
                if nodes.contains_key(id) {
                    nodes
                        .retain(|i, n| i == id || *i == 0 || n.parent != *parent || !n.name.eq_ignore_ascii_case(name));
                    let n = nodes.get_mut(id).expect("just checked");
                    (n.parent, n.name) = (*parent, name.clone());
                }
            }
            Op::Remove { id } => drop(nodes.remove(id)),
            Op::Flush { .. } => {}
        }
    }
    nodes
}

/// Writes a state of the simulated disk into a real directory.
fn restore(nodes: &BTreeMap<Id, Node>, to: &Path) {
    for (id, n) in nodes.iter().filter(|(id, _)| **id != 0) {
        // What lies in a directory that was lost is lost as well.
        let Some(path) = path_of(nodes, *id).map(|p| to.join(p)) else { continue };
        if n.dir {
            fs::create_dir_all(&path).unwrap();
        } else {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, &n.data).unwrap();
        }
    }
}

type Contents = BTreeMap<String, Vec<u8>>;

fn contents(root: &Path) -> Contents {
    fn walk(root: &Path, dir: &Path, out: &mut Contents) {
        for e in fs::read_dir(dir).unwrap().map(Result::unwrap) {
            let (path, name) = (e.path(), e.path().strip_prefix(root).unwrap().to_str().unwrap().to_owned());
            if name == VAULT_DIR {
            } else if path.is_dir() {
                walk(root, &path, out);
            } else {
                out.insert(name, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = Contents::new();
    walk(root, root, &mut out);
    out
}

fn differences(now: &Contents, wanted: &Contents) -> Vec<String> {
    let mut out: Vec<String> = now.keys().filter(|n| !wanted.contains_key(*n)).map(|n| format!("extra {n}")).collect();
    for (name, data) in wanted {
        match now.get(name) {
            None => out.push(format!("LOST {name}")),
            Some(d) if d != data => out.push(format!("DAMAGED {name}: {} of {} bytes", d.len(), data.len())),
            Some(_) => {}
        }
    }
    out
}

/// Does what a user would do after a crash, and returns what is wrong then.
fn recover(root: &Path, wanted: &Contents, finish: bool, may_be_new: bool) -> Vec<String> {
    let mut vault = match Vault::open(root, PW) {
        Ok(v) => v,
        // Before the first file is encrypted there may be no usable vault yet.
        // Then nothing was encrypted, and locking has to work as if new.
        Err(e) if may_be_new => {
            let found = differences(&contents(root), wanted);
            if !found.is_empty() || !vault::inspect(root).is_ok_and(|h| h.is_none()) {
                return [vec![format!("cannot be opened: {e}")], found].concat();
            }
            let options = Options { shred: false, place_program: false, sign: false, guard: false };
            Vault::create(root, PW, "", None, options, KDF).unwrap()
        }
        Err(e) => return vec![format!("cannot be opened: {e}")],
    };
    let progress = Progress::default();
    if finish {
        match vault.lock(&progress) {
            Ok(r) if r.problems.is_empty() => {}
            r => return vec![format!("cannot be locked: {r:?}")],
        }
    }
    match vault.unlock(&progress) {
        Ok(r) if r.problems.is_empty() => differences(&contents(root), wanted),
        r => vec![format!("cannot be unlocked: {r:?}")],
    }
}

/// Without WinFsp there is nothing to test, unless everything has to be.
fn no_winfsp() -> bool {
    let missing = !droplock::vfs::available();
    assert!(!missing || std::env::var_os("DROPLOCK_NEEDS_EVERYTHING").is_none(), "WinFsp is not installed");
    missing
}

// --- The tests -------------------------------------------------------------

/// Cuts the power at many moments while the folder is locked or unlocked, and
/// checks what is left. `new` means that there was no vault before.
fn cut(disk: &Mounted, cuts: usize, lock: bool, shred: bool, new: bool) {
    // For a longer test, set DROPLOCK_POWER_CUTS to a factor such as 20.
    let cuts = cuts * std::env::var("DROPLOCK_POWER_CUTS").map_or(1, |n| n.parse().unwrap());
    let start = {
        let mut state = disk.state.lock();
        state.log.clear();
        state.nodes.clone()
    };
    work_on(disk, lock, shred).unwrap();
    let log = std::mem::take(&mut disk.state.lock().log);
    let (journal, wanted) = (disk.journal, &disk.wanted);
    let mut failures: Vec<String> = (0..cuts)
        .into_par_iter()
        .filter_map(|i| {
            let mut rng = Rng(0x9E37_79B9 * (i as u64 + 1));
            let at = if i == 0 { log.len() } else { rng.below(log.len() + 1) };
            let nodes = after_power_cut(&start, &log[..at], journal, &mut rng);
            let tmp = tempfile::tempdir().unwrap();
            restore(&nodes, tmp.path());
            let finish = i % 2 == 0;
            let wrong = recover(&tmp.path().join("folder"), wanted, finish, new);
            (!wrong.is_empty()).then(|| {
                let last =
                    log.get(at.saturating_sub(1)).map(|op| format!("{op:?}").chars().take(120).collect::<String>());
                format!("cut {i} after {at} of {} operations ({last:?}), finish: {finish}: {wrong:?}", log.len())
            })
        })
        .collect();
    let count = failures.len();
    failures.truncate(5);
    assert!(failures.is_empty(), "{count} of {cuts} power cuts lost something:\n{}", failures.join("\n"));
    println!("{cuts} power cuts during {} operations: nothing lost", log.len());
}

fn power_cuts(journal: bool, shred: bool, large: bool, cuts: usize) {
    if no_winfsp() {
        return;
    }
    let disk = mount(journal, large);
    cut(&disk, cuts, true, shred, true);
    assert!(files_on(&disk.state.lock().nodes).is_empty());
    cut(&disk, cuts, false, shred, false);
    assert!(differences(&files_on(&disk.state.lock().nodes), &disk.wanted).is_empty());
    // The second time the vault exists already and gets a new key.
    cut(&disk, cuts, true, shred, false);
}

#[test]
fn power_cuts_on_ntfs() {
    power_cuts(true, true, false, 120);
    power_cuts(true, false, false, 60);
}

#[test]
fn power_cuts_on_usb_sticks() {
    power_cuts(false, true, false, 120);
    power_cuts(false, false, false, 60);
}

#[test]
fn power_cuts_with_a_large_file() {
    power_cuts(true, true, true, 12);
    power_cuts(false, true, true, 12);
}

/// Lets single operations fail, or the disk disappear, at many moments.
fn failures(journal: bool) {
    if no_winfsp() {
        return;
    }
    let mut rng = Rng(7);
    let mut struck = 0;
    let disk = mount(journal, false);
    for round in 0..100 {
        let shred = round % 2 == 0;
        let work = |fault: Option<Fault>, lock: bool| {
            let mut state = disk.state.lock();
            (state.fault, state.seen) = (fault, 0);
            state.log.clear();
            drop(state);
            let result = work_on(&disk, lock, shred);
            disk.state.lock().fault = None;
            result
        };
        let fault = Fault { after: 1 + rng.below(150), forever: round % 3 == 0, full: rng.below(2) == 0 };
        let broken = work(Some(fault), round % 4 < 2);
        assert!(!broken.as_ref().is_err_and(|e| e.contains("CRASHED")), "{fault:?}: {broken:?}");
        struck += usize::from(disk.state.lock().seen >= fault.after);
        // The disk works again.
        let fixed = if round % 5 == 0 { work(None, true) } else { Ok(()) }.and_then(|()| work(None, false));
        let wrong = differences(&files_on(&disk.state.lock().nodes), &disk.wanted);
        assert!(fixed.is_ok() && wrong.is_empty(), "round {round}, after {fault:?} ({broken:?}): {fixed:?} {wrong:?}");
    }
    assert!(struck > 40, "only {struck} operations failed");
    println!("{struck} disk failures: nothing lost");
}

#[test]
fn disk_failures_on_ntfs() {
    failures(true);
}

#[test]
fn disk_failures_on_usb_sticks() {
    failures(false);
}
