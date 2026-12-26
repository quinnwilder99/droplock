//! Shows an open vault as a drive letter. Files are decrypted in memory as
//! programs read them and encrypted before anything reaches the disk.
//!
//! This needs the WinFsp driver. Without it, everything else still works.

use crate::blob::OpenBlob;
use crate::error::{Error, Result};
use crate::platform;
use crate::tree::{ATTR_ARCHIVE, ATTR_DIRECTORY, ATTR_NORMAL, BlobId, FileData, Kind, Meta, Node, NodeId, ROOT, Tree};
use crate::vault::Vault;
use parking_lot::{Condvar, Mutex, RwLock};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::c_void;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::thread::JoinHandle;
use std::time::Duration;
use windows::Win32::Foundation::*;
use windows::Win32::System::LibraryLoader::LoadLibraryW;
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows::core::PCWSTR;
use winfsp::constants::FspCleanupFlags;
use winfsp::filesystem::*;
use winfsp::host::{FileSystemHost, VolumeParams};
use winfsp::{FspError, U16CStr};

type FsResult<T> = winfsp::Result<T>;

/// Whether this build of Droplock can open virtual drives at all.
pub const SUPPORTED: bool = true;

const FILE_DIRECTORY_FILE: u32 = 1;
/// How often changes are committed to disk while the drive is open.
const FLUSH_EVERY: Duration = Duration::from_secs(1);

/// Loads the WinFsp library from its installation directory, which only
/// administrators can change. Never from the current or program directory: on
/// a USB stick, anyone could have put a fake one there.
pub fn available() -> bool {
    static LOADED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let load = || {
        let dir = [r"SOFTWARE\WOW6432Node\WinFsp", r"SOFTWARE\WinFsp"]
            .iter()
            .find_map(|key| platform::read_registry(HKEY_LOCAL_MACHINE, key, "InstallDir"))?;
        let name = if cfg!(target_arch = "aarch64") { "winfsp-a64.dll" } else { "winfsp-x64.dll" };
        let dll = platform::wide(Path::new(&dir).join("bin").join(name));
        // SAFETY: an absolute, null-terminated path. The library stays loaded.
        unsafe { LoadLibraryW(PCWSTR(dll.as_ptr())) }.ok()
    };
    *LOADED.get_or_init(|| load().is_some())
}

struct OpenFile {
    blob: Mutex<OpenBlob>,
    handles: AtomicUsize,
}

/// Lock order: a file's `blob`, then `tree`, then `files`. Code that holds
/// `files` may only try to lock a blob, never wait for it. The other locks are
/// not held while taking one of these, except `flushing`, which comes first.
struct Shared {
    vault: Vault,
    tree: RwLock<Tree>,
    files: Mutex<HashMap<NodeId, Arc<OpenFile>>>,
    dirty: AtomicBool,
    /// Blobs to delete, and files to trim, once an index without them is saved.
    doomed: Mutex<Vec<BlobId>>,
    shrunk: Mutex<HashSet<NodeId>>,
    flushing: Mutex<()>,
    last_error: Mutex<Option<String>>,
    descriptor: Vec<u8>,
    label: String,
}

impl Shared {
    /// Commits all changes. Data is flushed before the index that refers to
    /// it, and nothing is deleted while a saved index still needs it.
    fn flush(&self) -> Result<()> {
        let _one_at_a_time = self.flushing.lock();
        if !self.dirty.swap(false, SeqCst) {
            return Ok(());
        }
        // Taken before the snapshot, so the snapshot cannot refer to them.
        let doomed = std::mem::take(&mut *self.doomed.lock());
        let shrunk = std::mem::take(&mut *self.shrunk.lock());
        let snapshot = self.tree.read().clone();
        let files: Vec<(NodeId, Arc<OpenFile>)> = self.files.lock().iter().map(|(id, f)| (*id, f.clone())).collect();

        let result = files
            .iter()
            .try_for_each(|(_, f)| f.blob.lock().flush())
            .map_err(|source| Error::Io { what: "save changes".into(), source })
            .and_then(|()| self.vault.save_index(&snapshot));
        if let Err(e) = result {
            self.doomed.lock().extend(doomed);
            self.shrunk.lock().extend(shrunk);
            self.dirty.store(true, SeqCst);
            *self.last_error.lock() = Some(e.to_string());
            return Err(e);
        }
        *self.last_error.lock() = None;

        self.vault.delete_blobs(&doomed);
        for id in shrunk {
            let Some(saved) = snapshot.get(id).and_then(Node::file) else { continue };
            let file = self.open_file(id, saved.blob);
            let mut blob = file.blob.lock();
            let now = self.tree.read().get(id).and_then(Node::file).map(|f| (f.blob, f.valid));
            if let Some((current, valid)) = now
                && current == saved.blob
                && blob.id() == current
            {
                let _ = blob.trim(valid.max(saved.valid));
            }
        }
        drop(files);
        self.files.lock().retain(|_, f| {
            f.handles.load(SeqCst) > 0 || Arc::strong_count(f) > 1 || !f.blob.try_lock().is_some_and(|b| b.is_clean())
        });
        Ok(())
    }

    fn changed(&self) {
        self.dirty.store(true, SeqCst);
    }

    fn open_file(&self, id: NodeId, blob: BlobId) -> Arc<OpenFile> {
        self.files
            .lock()
            .entry(id)
            .or_insert_with(|| {
                Arc::new(OpenFile {
                    blob: Mutex::new(OpenBlob::new(&self.vault.data_dir(), &self.vault.master, blob)),
                    handles: AtomicUsize::new(0),
                })
            })
            .clone()
    }

    fn context(&self, id: NodeId, node: &Node) -> Handle {
        let file = node.file().map(|f| {
            let file = self.open_file(id, f.blob);
            file.handles.fetch_add(1, SeqCst);
            file
        });
        Handle { id, file, listing: DirBuffer::new() }
    }

    fn fill(&self, id: NodeId, out: &mut FileInfo) -> FsResult<()> {
        fill_info(id, self.tree.read().get(id).ok_or(STATUS_FILE_DELETED)?, out);
        Ok(())
    }

    /// Changes a file's length. New space reads as zeros.
    fn resize(&self, handle: &Handle, size: u64) -> FsResult<()> {
        let file = handle.file.as_ref().ok_or(STATUS_FILE_IS_A_DIRECTORY)?;
        let mut blob = file.blob.lock();
        let mut tree = self.tree.write();
        let data = tree.get_mut(handle.id).and_then(Node::file_mut).ok_or(STATUS_FILE_DELETED)?;
        let shrinks = size < data.valid;
        data.size = size;
        data.valid = data.valid.min(size);
        blob.shrink(data.valid);
        drop(tree);
        if shrinks {
            self.shrunk.lock().insert(handle.id);
        }
        self.changed();
        Ok(())
    }

    fn copy_descriptor(&self, out: Option<&mut [c_void]>) -> FsResult<u64> {
        if let Some(out) = out {
            if out.len() < self.descriptor.len() {
                return Err(STATUS_BUFFER_OVERFLOW.into());
            }
            // SAFETY: `out` is writable and was just checked to be long enough.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    self.descriptor.as_ptr(),
                    out.as_mut_ptr().cast::<u8>(),
                    self.descriptor.len(),
                );
            }
        }
        Ok(self.descriptor.len() as u64)
    }
}

fn fill_info(id: NodeId, node: &Node, out: &mut FileInfo) {
    let kind = if node.is_dir() { ATTR_DIRECTORY } else { 0 };
    let attrs = node.meta.attrs | kind;
    out.file_attributes = if attrs == 0 { ATTR_NORMAL } else { attrs };
    out.reparse_tag = 0;
    out.file_size = node.file().map_or(0, |f| f.size);
    out.allocation_size = out.file_size.next_multiple_of(4096);
    out.creation_time = node.meta.created;
    out.last_write_time = node.meta.modified;
    out.last_access_time = node.meta.modified;
    out.change_time = node.meta.modified;
    out.index_number = id + 1;
    out.hard_links = 0;
    out.ea_size = 0;
}

fn path_of(name: &U16CStr) -> FsResult<String> {
    name.to_string().map_err(|_| STATUS_OBJECT_NAME_INVALID.into())
}

fn split(path: &str) -> impl Iterator<Item = &str> {
    path.split('\\').filter(|p| !p.is_empty())
}

/// Finds the directory that contains `path`, and the last component.
fn parent_of<'a>(tree: &Tree, path: &'a str) -> FsResult<(NodeId, &'a str)> {
    let (dir, name) = path.rsplit_once('\\').ok_or(STATUS_OBJECT_NAME_INVALID)?;
    let parent = tree.find(split(dir)).filter(|id| tree.get(*id).is_some_and(Node::is_dir));
    Ok((parent.ok_or(STATUS_OBJECT_PATH_NOT_FOUND)?, name))
}

fn lookup(tree: &Tree, path: &str) -> FsResult<NodeId> {
    if let Some(id) = tree.find(split(path)) {
        return Ok(id);
    }
    parent_of(tree, path)?;
    Err(STATUS_OBJECT_NAME_NOT_FOUND.into())
}

pub struct Handle {
    id: NodeId,
    file: Option<Arc<OpenFile>>,
    listing: DirBuffer,
}

struct Drive(Arc<Shared>);

impl Drive {
    fn opened(&self, tree: &Tree, id: NodeId, info: &mut OpenFileInfo) -> FsResult<Handle> {
        let node = tree.get(id).ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
        fill_info(id, node, info.as_mut());
        // Reports the name as stored, whatever case the caller used.
        let name: Vec<u16> = format!("\\{}", tree.path(id).join("\\")).encode_utf16().collect();
        info.set_normalized_name(&name, None);
        Ok(self.0.context(id, node))
    }
}

impl FileSystemContext for Drive {
    type FileContext = Handle;

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        security_descriptor: Option<&mut [c_void]>,
        _reparse: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> FsResult<FileSecurity> {
        let tree = self.0.tree.read();
        let id = lookup(&tree, &path_of(file_name)?)?;
        let mut info = FileInfo::default();
        fill_info(id, tree.get(id).ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?, &mut info);
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: self.0.copy_descriptor(security_descriptor)?,
            attributes: info.file_attributes,
        })
    }

    fn open(&self, name: &U16CStr, _options: u32, _access: u32, info: &mut OpenFileInfo) -> FsResult<Handle> {
        let tree = self.0.tree.read();
        let id = lookup(&tree, &path_of(name)?)?;
        self.opened(&tree, id, info)
    }

    fn close(&self, handle: Handle) {
        let Some(file) = &handle.file else { return };
        if file.handles.fetch_sub(1, SeqCst) != 1 {
            return;
        }
        let mut blob = file.blob.lock();
        let now = self.0.tree.read().get(handle.id).and_then(Node::file).map(|f| (f.blob, f.valid));
        let padded = match now {
            Some((id, valid)) if id == blob.id() => blob.pad(valid),
            _ => Ok(false),
        };
        // The next flush retries after an error, and reports it.
        if !matches!(padded, Ok(false)) || blob.park().is_err() {
            let _ = blob.park();
            self.0.changed();
        }
    }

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
        let path = path_of(name)?;
        let mut tree = self.0.tree.write();
        let (parent, leaf) = parent_of(&tree, &path)?;
        if tree.child(parent, leaf).is_some() {
            return Err(STATUS_OBJECT_NAME_COLLISION.into());
        }
        let now = platform::now_filetime();
        let (kind, extra) = if options & FILE_DIRECTORY_FILE != 0 {
            (Kind::Dir(BTreeMap::new()), 0)
        } else {
            (Kind::File(FileData::empty()), ATTR_ARCHIVE)
        };
        let id = tree
            .insert(parent, leaf, Meta::new(attributes | extra, now, now), kind)
            .ok_or(STATUS_OBJECT_NAME_INVALID)?;
        self.0.changed();
        self.opened(&tree, id, info)
    }

    fn overwrite(
        &self,
        handle: &Handle,
        attributes: u32,
        replace: bool,
        _allocation: u64,
        _extra: Option<&[u8]>,
        info: &mut FileInfo,
    ) -> FsResult<()> {
        let file = handle.file.as_ref().ok_or(STATUS_FILE_IS_A_DIRECTORY)?;
        let mut blob = file.blob.lock();
        // The old contents stay on disk until the new ones are committed.
        let fresh = FileData::empty();
        blob.replace(&self.0.vault.master, fresh.blob)?;
        let mut tree = self.0.tree.write();
        let node = tree.get_mut(handle.id).ok_or(STATUS_FILE_DELETED)?;
        let old = if replace { 0 } else { node.meta.attrs };
        let now = platform::now_filetime();
        node.meta = Meta::new(old | attributes | ATTR_ARCHIVE, node.meta.created, now);
        let data = node.file_mut().ok_or(STATUS_FILE_IS_A_DIRECTORY)?;
        let old = std::mem::replace(data, fresh).blob;
        fill_info(handle.id, node, info);
        drop(tree);
        self.0.doomed.lock().push(old);
        self.0.changed();
        Ok(())
    }

    fn cleanup(&self, handle: &Handle, _name: Option<&U16CStr>, flags: u32) {
        use FspCleanupFlags::*;
        if FspCleanupDelete.is_flagged(flags) {
            let removed = self.0.tree.write().remove(handle.id);
            if let Some(f) = removed.as_ref().and_then(Node::file) {
                self.0.doomed.lock().push(f.blob);
            }
            self.0.changed();
        } else if FspCleanupSetLastWriteTime.is_flagged(flags) || FspCleanupSetArchiveBit.is_flagged(flags) {
            let mut tree = self.0.tree.write();
            if let Some(node) = tree.get_mut(handle.id) {
                if FspCleanupSetLastWriteTime.is_flagged(flags) {
                    node.meta.modified = platform::now_filetime();
                }
                if FspCleanupSetArchiveBit.is_flagged(flags) && !node.is_dir() {
                    node.meta.attrs |= ATTR_ARCHIVE;
                }
                self.0.changed();
            }
        }
    }

    fn flush(&self, handle: Option<&Handle>, info: &mut FileInfo) -> FsResult<()> {
        // A program that asks for a flush expects its data to survive a crash.
        self.0.flush().map_err(|_| STATUS_UNEXPECTED_IO_ERROR)?;
        match handle {
            Some(h) => self.0.fill(h.id, info),
            None => Ok(()),
        }
    }

    fn get_file_info(&self, handle: &Handle, info: &mut FileInfo) -> FsResult<()> {
        self.0.fill(handle.id, info)
    }

    fn get_security(&self, _handle: &Handle, out: Option<&mut [c_void]>) -> FsResult<u64> {
        self.0.copy_descriptor(out)
    }

    fn set_security(&self, _handle: &Handle, _info: u32, _change: ModificationDescriptor) -> FsResult<()> {
        // The whole drive belongs to one user. Copy tools try to carry
        // permissions over, so this succeeds without changing anything.
        Ok(())
    }

    fn read_directory(
        &self,
        handle: &Handle,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> FsResult<u32> {
        if let Ok(lock) = handle.listing.acquire(marker.is_none(), None) {
            let tree = self.0.tree.read();
            let children = tree.children(handle.id).ok_or(STATUS_NOT_A_DIRECTORY)?;
            let add = |name: &str, id: NodeId| -> FsResult<()> {
                let mut entry: DirInfo = DirInfo::new();
                if let Some(node) = tree.get(id) {
                    fill_info(id, node, entry.file_info_mut());
                    entry.set_name(name)?;
                    lock.write(&mut entry)?;
                }
                Ok(())
            };
            if handle.id != ROOT {
                let parent = tree.get(handle.id).map_or(ROOT, |n| n.parent);
                add(".", handle.id)?;
                add("..", parent)?;
            }
            for id in children.values() {
                add(&tree.get(*id).ok_or(STATUS_FILE_DELETED)?.name, *id)?;
            }
        }
        Ok(handle.listing.read(marker, buffer))
    }

    fn rename(&self, handle: &Handle, _old: &U16CStr, new: &U16CStr, replace: bool) -> FsResult<()> {
        let path = path_of(new)?;
        let mut tree = self.0.tree.write();
        let (parent, leaf) = parent_of(&tree, &path)?;
        let mut old_blob = None;
        if let Some(target) = tree.child(parent, leaf).filter(|t| *t != handle.id) {
            if !replace {
                return Err(STATUS_OBJECT_NAME_COLLISION.into());
            }
            let is_dir = |id| tree.get(id).is_some_and(Node::is_dir);
            if is_dir(target) || is_dir(handle.id) {
                return Err(STATUS_ACCESS_DENIED.into());
            }
            old_blob = tree.remove(target).and_then(|n| n.file().map(|f| f.blob));
        }
        if !tree.rename(handle.id, parent, leaf) {
            return Err(STATUS_ACCESS_DENIED.into());
        }
        drop(tree);
        self.0.doomed.lock().extend(old_blob);
        self.0.changed();
        Ok(())
    }

    fn set_basic_info(
        &self,
        handle: &Handle,
        attributes: u32,
        created: u64,
        _accessed: u64,
        written: u64,
        _changed: u64,
        info: &mut FileInfo,
    ) -> FsResult<()> {
        let mut tree = self.0.tree.write();
        let node = tree.get_mut(handle.id).ok_or(STATUS_FILE_DELETED)?;
        let old = node.meta;
        node.meta = Meta::new(
            if attributes == u32::MAX { old.attrs } else { attributes },
            if created == 0 { old.created } else { created },
            if written == 0 { old.modified } else { written },
        );
        fill_info(handle.id, node, info);
        self.0.changed();
        Ok(())
    }

    fn set_delete(&self, handle: &Handle, _name: &U16CStr, delete: bool) -> FsResult<()> {
        if handle.id == ROOT {
            return Err(STATUS_ACCESS_DENIED.into());
        }
        if delete && self.0.tree.read().children(handle.id).is_some_and(|c| !c.is_empty()) {
            return Err(STATUS_DIRECTORY_NOT_EMPTY.into());
        }
        Ok(())
    }

    fn set_file_size(&self, handle: &Handle, size: u64, allocation: bool, info: &mut FileInfo) -> FsResult<()> {
        let current = self.0.tree.read().get(handle.id).and_then(Node::file).map_or(0, |f| f.size);
        // Reserving space does not change the length unless it cuts data off.
        if !allocation || size < current {
            self.0.resize(handle, size)?;
        }
        self.0.fill(handle.id, info)
    }

    fn read(&self, handle: &Handle, buffer: &mut [u8], offset: u64) -> FsResult<u32> {
        let file = handle.file.as_ref().ok_or(STATUS_FILE_IS_A_DIRECTORY)?;
        let mut blob = file.blob.lock();
        let (size, valid) = {
            let tree = self.0.tree.read();
            let f = tree.get(handle.id).and_then(Node::file).ok_or(STATUS_FILE_DELETED)?;
            (f.size, f.valid)
        };
        if offset >= size {
            return Err(STATUS_END_OF_FILE.into());
        }
        blob.read(buffer, offset, size, valid).map(|n| n as u32).map_err(io_status)
    }

    fn write(
        &self,
        handle: &Handle,
        mut data: &[u8],
        mut offset: u64,
        to_end: bool,
        constrained: bool,
        info: &mut FileInfo,
    ) -> FsResult<u32> {
        let file = handle.file.as_ref().ok_or(STATUS_FILE_IS_A_DIRECTORY)?;
        let mut blob = file.blob.lock();
        let (size, valid) = {
            let tree = self.0.tree.read();
            let f = tree.get(handle.id).and_then(Node::file).ok_or(STATUS_FILE_DELETED)?;
            (f.size, f.valid)
        };
        if to_end {
            offset = size;
        }
        if constrained {
            // The cache manager may not extend a file.
            let room = size.saturating_sub(offset).min(data.len() as u64) as usize;
            data = &data[..room];
        }
        if !data.is_empty() {
            let valid = blob.write(data, offset, valid).map_err(io_status)?;
            let mut tree = self.0.tree.write();
            let f = tree.get_mut(handle.id).and_then(Node::file_mut).ok_or(STATUS_FILE_DELETED)?;
            f.valid = valid;
            f.size = f.size.max(offset + data.len() as u64);
            drop(tree);
            self.0.changed();
        }
        self.0.fill(handle.id, info)?;
        Ok(data.len() as u32)
    }

    fn get_volume_info(&self, info: &mut VolumeInfo) -> FsResult<()> {
        let space = platform::disk_space(&self.0.vault.dir)?;
        info.total_size = space.total;
        info.free_size = space.free;
        info.set_volume_label(&self.0.label);
        Ok(())
    }
}

fn io_status(e: std::io::Error) -> FspError {
    match e.kind() {
        // Tampered data must read as an error, never as wrong contents.
        std::io::ErrorKind::InvalidData => STATUS_CRC_ERROR.into(),
        _ => e.into(),
    }
}

/// A vault that is currently visible as a drive.
pub struct Mounted {
    host: Option<FileSystemHost<Drive>>,
    shared: Arc<Shared>,
    stop: Arc<(Mutex<bool>, Condvar)>,
    flusher: Option<JoinHandle<()>>,
    letter: char,
}

impl Mounted {
    pub fn new(vault: Vault, letter: char) -> Result<Mounted> {
        let dir = vault.dir.clone();
        let guard = vault.header.options.guard && platform::can_guard(&dir);
        Self::mount(vault, letter).inspect_err(|_| {
            if guard {
                let _ = platform::set_guard(&dir, true);
            }
        })
    }

    fn mount(mut vault: Vault, letter: char) -> Result<Mounted> {
        let fail = |e: String| Error::Other(format!("The virtual drive could not be opened: {e}"));
        if !available() {
            return Err(fail("WinFsp is not installed".into()));
        }
        vault.begin_work()?;
        let tree = std::mem::take(&mut vault.tree);
        let folder = vault.folder();
        let label = folder.file_name().map_or("Droplock".into(), |n| n.to_string_lossy().into_owned());
        let shared = Arc::new(Shared {
            vault,
            tree: RwLock::new(tree),
            files: Mutex::default(),
            dirty: AtomicBool::new(false),
            doomed: Mutex::default(),
            shrunk: Mutex::default(),
            flushing: Mutex::default(),
            last_error: Mutex::default(),
            descriptor: platform::private_descriptor().map_err(|e| fail(e.to_string()))?,
            label,
        });

        let mut params = VolumeParams::new();
        params
            .filesystem_name("Droplock")
            .sector_size(512)
            .sectors_per_allocation_unit(8)
            .max_component_length(255)
            .volume_serial_number(u32::from_le_bytes(crate::crypto::random()))
            .volume_creation_time(platform::now_filetime())
            .file_info_timeout(1000)
            .case_sensitive_search(false)
            .case_preserved_names(true)
            .unicode_on_disk(true)
            .persistent_acls(true)
            .post_cleanup_when_modified_only(true)
            // Keeps Windows from holding plaintext in its cache after a close.
            .flush_and_purge_on_cleanup(true);
        let mut host: FileSystemHost<Drive> =
            FileSystemHost::new(params, Drive(shared.clone())).map_err(|e| fail(e.message()))?;
        host.mount(&format!("{letter}:")).map_err(|e| fail(e.message()))?;
        host.start().map_err(|e| fail(e.message()))?;

        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let flusher = std::thread::spawn({
            let (shared, stop) = (shared.clone(), stop.clone());
            move || {
                let mut stopped = stop.0.lock();
                while !*stopped {
                    stop.1.wait_for(&mut stopped, FLUSH_EVERY);
                    let _ = shared.flush(); // Reported through `last_error`.
                }
            }
        });
        Ok(Mounted { host: Some(host), shared, stop, flusher: Some(flusher), letter })
    }

    pub fn root(&self) -> String {
        format!("{}:\\", self.letter)
    }

    /// Names of files that programs have open right now.
    pub fn open_files(&self) -> Vec<String> {
        let open: Vec<NodeId> = {
            let files = self.shared.files.lock();
            files.iter().filter(|(_, f)| f.handles.load(SeqCst) > 0).map(|(id, _)| *id).collect()
        };
        let tree = self.shared.tree.read();
        open.iter().filter(|id| tree.get(**id).is_some()).map(|id| tree.path(*id).join("\\")).collect()
    }

    /// The reason recent changes could not be saved, if they could not.
    pub fn error(&self) -> Option<String> {
        self.shared.last_error.lock().clone()
    }

    /// Saves everything and removes the drive. If saving fails, the drive
    /// stays, so that nothing is lost and it can be tried again. The second
    /// value reports changes made at the very last moment that were not saved.
    #[allow(clippy::result_large_err)]
    pub fn close(mut self) -> std::result::Result<(Vault, Option<Error>), (Mounted, Error)> {
        if let Err(e) = self.shared.flush() {
            return Err((self, e));
        }
        self.shut_down();
        let shared = self.shared.clone();
        drop(self);
        let late = shared.flush().err();
        let shared = Arc::into_inner(shared).expect("the drive and its thread have ended");
        let mut vault = shared.vault;
        vault.tree = shared.tree.into_inner();
        vault.end_work();
        Ok((vault, late))
    }

    fn shut_down(&mut self) {
        drop(self.host.take()); // Removes the drive and waits for its threads.
        *self.stop.0.lock() = true;
        self.stop.1.notify_all();
        if let Some(t) = self.flusher.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        self.shut_down();
        let _ = self.shared.flush();
    }
}
