//! Encrypted file contents. A blob is a plain sequence of sealed chunks:
//! chunk `i` starts at `i * SEALED_CHUNK` and holds up to `CHUNK` bytes.

use crate::crypto::{CHUNK, ChunkCipher, Key, NONCE_LEN, OVERHEAD, SEALED_CHUNK, TAG_LEN, hex};
use crate::platform::{self, Disk, PAGE, Pages};
use crate::tree::{BlobId, FileData};
use rayon::prelude::*;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use zeroize::Zeroizing;

pub fn path(data_dir: &Path, id: &BlobId) -> PathBuf {
    let name = hex(id);
    data_dir.join(&name[..2]).join(name)
}

/// Size on disk of a blob holding `len` bytes.
pub fn sealed_len(len: u64) -> u64 {
    len + len.div_ceil(CHUNK as u64) * OVERHEAD as u64
}

/// The length that is stored for a file of `len` bytes. Rounding hides exact
/// sizes, which could otherwise identify well-known files. This is the Padmé
/// scheme: it adds at most 12 %, and far less for large files.
pub fn padded(len: u64) -> u64 {
    if len == 0 {
        return 0;
    }
    let len = len.max(1024);
    let exponent = u64::from(len.ilog2());
    let kept = u64::from(exponent.ilog2()) + 1;
    len.next_multiple_of(1 << (exponent - kept))
}

pub fn damaged() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "the encrypted data was altered or damaged")
}

/// Files from this size on are encrypted by several cores at once.
pub const LARGE: u64 = 8 * 1024 * 1024;

/// How to walk through a file: in windows of `groups` pieces that are worked on
/// in parallel, each of `chunks` chunks.
#[derive(Clone, Copy)]
struct Plan {
    groups: usize,
    chunks: usize,
    /// Bypass the Windows cache.
    direct: bool,
}

impl Plan {
    fn new(len: u64, disk: Disk) -> Plan {
        if len >= LARGE {
            Plan { groups: 4, chunks: 64, direct: disk.direct }
        } else {
            Plan { groups: 1, chunks: 16, direct: false }
        }
    }

    fn is_wide(&self) -> bool {
        self.groups > 1
    }

    /// Start of the block that has to be written for a byte at `offset`.
    fn floor(&self, offset: u64) -> u64 {
        if self.direct { offset - offset % PAGE as u64 } else { offset }
    }

    fn window(&self) -> u64 {
        (self.groups * self.chunks) as u64
    }
}

/// Runs `work`. If the disk turns out not to support unbuffered access after
/// all, runs it again without.
fn with_plan<T>(len: u64, disk: Disk, mut work: impl FnMut(Plan) -> io::Result<T>) -> io::Result<T> {
    const INVALID_PARAMETER: i32 = 87;
    let plan = Plan::new(len, disk);
    match work(plan) {
        Err(e) if plan.direct && e.raw_os_error() == Some(INVALID_PARAMETER) => work(Plan { direct: false, ..plan }),
        r => r,
    }
}

/// Produces a file of `len` bytes window by window. `unit` is the number of
/// bytes each chunk takes up in it. `fill` makes the bytes of a window that
/// starts at the given chunk; meanwhile the window before it is written.
/// `written` is told how many chunks are finished and may stop the work.
fn produce(
    out: &File,
    len: u64,
    unit: usize,
    plan: Plan,
    fill: impl Fn(u64, &mut [u8]) -> io::Result<()> + Sync,
    mut written: impl FnMut(u64) -> io::Result<()>,
) -> io::Result<()> {
    let direct = if plan.direct {
        out.set_len(len)?; // Reserves the space in one piece.
        Some(platform::reopen(out, true, true)?)
    } else {
        None
    };
    let target = direct.as_ref().unwrap_or(out);
    let window = plan.window() * unit as u64;
    // `start..end` of the file belongs to the window; the buffer begins with
    // the end of the window before it, back to a whole block.
    let range = |i: u64| (len.min(i * window), len.min((i + 1) * window));
    let buffer = || Pages::new((window.min(len) as usize).next_multiple_of(PAGE) + 2 * PAGE);
    let make = |i: u64, buf: &mut Pages| {
        let (start, end) = range(i);
        let base = plan.floor(start);
        fill(i * plan.window(), &mut buf[(start - base) as usize..(end - base) as usize])
    };
    let write = |i: u64, buf: &mut Pages| {
        let (start, end) = range(i);
        let base = plan.floor(start);
        let mut to = plan.floor(end);
        if end == len && to < end {
            buf[(end - base) as usize..].fill(0);
            to += PAGE as u64;
        }
        platform::write_at(target, &buf[..(to - base) as usize], base)
    };
    let mut now = buffer();
    let mut next = if window < len { buffer() } else { Pages::new(0) };
    make(0, &mut now)?;
    for i in 0.. {
        let (start, end) = range(i);
        if end == len {
            write(i, &mut now)?;
        } else {
            let (base, rest) = (plan.floor(start), plan.floor(end));
            next[..(end - rest) as usize].copy_from_slice(&now[(rest - base) as usize..(end - base) as usize]);
            if plan.is_wide() {
                let (a, b) = rayon::join(|| write(i, &mut now), || make(i + 1, &mut next));
                a.and(b)?;
            } else {
                write(i, &mut now)?;
                make(i + 1, &mut next)?;
            }
        }
        written(((i + 1) * plan.window()).min(len.div_ceil(unit as u64)))?;
        if end == len {
            break;
        }
        std::mem::swap(&mut now, &mut next);
    }
    if plan.direct {
        out.set_len(len)?; // Without the rest of the last block.
    }
    Ok(())
}

/// Calls `work` for each group of `chunks` chunks in `buf`, with a handle of its
/// own to `file`, since Windows runs only one operation at a time on a handle.
fn in_groups(
    file: &File,
    plan: Plan,
    first: u64,
    group: usize,
    buf: &mut [u8],
    work: impl Fn(&File, u64, &mut [u8]) -> io::Result<()> + Sync,
) -> io::Result<()> {
    if !plan.is_wide() {
        return work(file, first, buf);
    }
    buf.par_chunks_mut(group).enumerate().try_for_each(|(i, part)| {
        work(&platform::reopen(file, false, plan.direct)?, first + (i * plan.chunks) as u64, part)
    })
}

/// Reports progress in plaintext bytes.
fn ticker(len: u64, mut tick: impl FnMut(u64) -> io::Result<()>) -> impl FnMut(u64) -> io::Result<()> {
    let mut done = 0;
    move |chunks| {
        let now = len.min(chunks * CHUNK as u64).max(done);
        let new = now - std::mem::replace(&mut done, now);
        tick(new)
    }
}

/// Encrypts all of `src` into a new blob, sends it to the disk, then reads it
/// back and authenticates every chunk. Returns the number of plaintext bytes.
/// `tick` is called with the bytes done and may abort with an error. Nobody
/// may be able to change `src` meanwhile. See [`Disk::settle`] for when the
/// blob is certain to be on disk.
pub fn encrypt(
    data_dir: &Path,
    master: &Key,
    id: BlobId,
    src: &File,
    disk: Disk,
    mut tick: impl FnMut(u64) -> io::Result<()>,
) -> io::Result<u64> {
    let size = src.metadata()?.len();
    if size == 0 {
        return Ok(0); // Empty files have no blob.
    }
    let cipher = ChunkCipher::new(master, id);
    let path = path(data_dir, &id);
    let stored = padded(size);
    let changed = || io::Error::other("it was changed by another program meanwhile");

    let fill = |plan: Plan, file: &File, first: u64, part: &mut [u8]| {
        // Unbuffered reads need whole blocks, so they cannot go into the
        // spaces between nonces and tags.
        let start = first * CHUNK as u64;
        let mut blocks = Pages::new(if plan.direct { part.len().div_ceil(SEALED_CHUNK) * CHUNK } else { 0 });
        let got = platform::read_at(file, &mut blocks, start)?;
        for (index, sealed) in (first..).zip(part.chunks_mut(SEALED_CHUNK)) {
            let at = index * CHUNK as u64;
            let body = NONCE_LEN..sealed.len() - TAG_LEN;
            let plain = &mut sealed[body];
            let real = size.saturating_sub(at).min(plain.len() as u64) as usize;
            if real == 0 {
                // Only padding from here on.
            } else if plan.direct {
                let from = (at - start) as usize;
                plain[..real].copy_from_slice(blocks[..got].get(from..from + real).ok_or_else(changed)?);
            } else if platform::read_at(file, &mut plain[..real], at)? != real {
                return Err(changed());
            }
            plain[real..].fill(0);
            cipher.seal_in_place(index, sealed);
        }
        Ok(())
    };
    let mut attempt = |plan: Plan| {
        let out = create_blob(&path)?;
        let result = (|| {
            let group = plan.chunks * SEALED_CHUNK;
            produce(
                &out,
                sealed_len(stored),
                SEALED_CHUNK,
                plan,
                |first, buf| in_groups(src, plan, first, group, buf, |f, i, part| fill(plan, f, i, part)),
                ticker(size, &mut tick),
            )?;
            disk.settle(&out)?;
            verify(&cipher, &out, stored, plan)
        })();
        if result.is_err() {
            drop(out);
            let _ = fs::remove_file(&path);
        }
        result
    };
    with_plan(size, disk, &mut attempt)?;
    Ok(size)
}

fn create_blob(path: &Path) -> io::Result<File> {
    let create = || OpenOptions::new().read(true).write(true).create_new(true).open(path);
    create().or_else(|e| {
        if e.kind() != io::ErrorKind::NotFound {
            return Err(e);
        }
        fs::create_dir_all(path.parent().expect("blobs live in a subdirectory"))?;
        create()
    })
}

fn verify(cipher: &ChunkCipher, file: &File, size: u64, plan: Plan) -> io::Result<()> {
    if file.metadata()?.len() != sealed_len(size) {
        return Err(damaged());
    }
    let group = (plan.chunks * CHUNK) as u64;
    let check = |file: &File, i: u64, buf: &mut Pages| {
        let first = i * plan.chunks as u64;
        let chunks = (size.min((i + 1) * group) - i * group).div_ceil(CHUNK as u64);
        open_chunks(cipher, file, first, chunks, plan.direct, buf, |_, _| Ok(()))
    };
    let groups = size.div_ceil(group);
    let room = (size.min(group) as usize).div_ceil(CHUNK) * SEALED_CHUNK + 2 * PAGE;
    if !plan.is_wide() {
        let mut buf = Pages::new(room);
        return (0..groups).try_for_each(|i| check(file, i, &mut buf));
    }
    let next = AtomicU64::new(0);
    (0..2 * plan.groups).into_par_iter().try_for_each(|_| {
        let file = platform::reopen(file, false, plan.direct)?;
        let mut buf = Pages::new(room);
        loop {
            let i = next.fetch_add(1, Relaxed);
            if i >= groups {
                return Ok(());
            }
            check(&file, i, &mut buf)?;
        }
    })
}

/// Reads `count` chunks from `first` on, and hands each one's plaintext to `use_it`.
fn open_chunks(
    cipher: &ChunkCipher,
    file: &File,
    first: u64,
    count: u64,
    direct: bool,
    buf: &mut Pages,
    mut use_it: impl FnMut(u64, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let start = first * SEALED_CHUNK as u64;
    let skip = if direct { (start % PAGE as u64) as usize } else { 0 };
    let mut wanted = skip + count as usize * SEALED_CHUNK;
    if direct {
        wanted = wanted.next_multiple_of(PAGE);
    }
    let n = platform::read_at(file, &mut buf[..wanted], start - skip as u64)?;
    let sealed = buf[..n].get_mut(skip..).ok_or_else(damaged)?;
    for i in 0..count {
        let at = i as usize * SEALED_CHUNK;
        let end = sealed.len().min(at + SEALED_CHUNK);
        let chunk = sealed.get_mut(at..end).ok_or_else(damaged)?;
        use_it(first + i, cipher.open(first + i, chunk).ok_or_else(damaged)?)?;
    }
    Ok(())
}

/// Reads and authenticates everything that belongs to a file, without keeping
/// any of it.
pub fn check(
    data_dir: &Path,
    master: &Key,
    data: &FileData,
    mut tick: impl FnMut(u64) -> io::Result<()>,
) -> io::Result<()> {
    const CHUNKS: u64 = 16;
    let valid = data.valid.min(data.size);
    if valid == 0 {
        return Ok(());
    }
    let src = open_stored(data_dir, data, valid)?;
    let cipher = ChunkCipher::new(master, data.blob);
    let total = valid.div_ceil(CHUNK as u64);
    let mut buf = Pages::new(total.min(CHUNKS) as usize * SEALED_CHUNK);
    let mut tick = ticker(valid, &mut tick);
    for first in (0..total).step_by(CHUNKS as usize) {
        let count = CHUNKS.min(total - first);
        open_chunks(&cipher, &src, first, count, false, &mut buf, |index, plain| {
            let wanted = (valid - index * CHUNK as u64).min(CHUNK as u64);
            if (plain.len() as u64) < wanted { Err(damaged()) } else { Ok(()) }
        })?;
        tick(first + count)?;
    }
    Ok(())
}

/// Opens the encrypted form of a file, if all of it can be there.
fn open_stored(data_dir: &Path, data: &FileData, valid: u64) -> io::Result<File> {
    let src = File::open(path(data_dir, &data.blob)).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => damaged(),
        _ => e,
    })?;
    if src.metadata()?.len() < sealed_len(valid) { Err(damaged()) } else { Ok(src) }
}

/// Decrypts a whole file into the empty file `dst`.
pub fn decrypt(
    data_dir: &Path,
    master: &Key,
    data: &FileData,
    dst: &File,
    disk: Disk,
    mut tick: impl FnMut(u64) -> io::Result<()>,
) -> io::Result<()> {
    let valid = data.valid.min(data.size);
    if valid > 0 {
        let src = open_stored(data_dir, data, valid)?;
        let cipher = ChunkCipher::new(master, data.blob);
        with_plan(valid, disk, |plan| {
            let fill = |file: &File, first: u64, part: &mut [u8]| {
                let count = part.len().div_ceil(CHUNK);
                let mut buf = Pages::new(count * SEALED_CHUNK + 2 * PAGE);
                open_chunks(&cipher, file, first, count as u64, plan.direct, &mut buf, |index, plain| {
                    let at = (index - first) as usize * CHUNK;
                    let wanted = (part.len() - at).min(CHUNK);
                    // Bytes past `valid` are left over from before the file shrank.
                    part[at..at + wanted].copy_from_slice(plain.get(..wanted).ok_or_else(damaged)?);
                    Ok(())
                })
            };
            produce(
                dst,
                valid,
                CHUNK,
                plan,
                |first, buf| in_groups(&src, plan, first, plan.chunks * CHUNK, buf, fill),
                ticker(valid, &mut tick),
            )
        })?;
    }
    // Anything past `valid` is zeros, which extending the file provides.
    dst.set_len(data.size)
}

/// Random access to one blob, with a one-chunk write-back cache.
pub struct OpenBlob {
    data_dir: PathBuf,
    cipher: ChunkCipher,
    id: BlobId,
    file: Option<File>,
    index: Option<u64>,
    chunk: Zeroizing<Vec<u8>>,
    dirty: bool,
    unsynced: bool,
    /// Written to since the stored length was last rounded.
    unpadded: bool,
}

impl OpenBlob {
    pub fn new(data_dir: &Path, master: &Key, id: BlobId) -> Self {
        OpenBlob {
            data_dir: data_dir.to_owned(),
            cipher: ChunkCipher::new(master, id),
            id,
            file: None,
            index: None,
            // Full capacity up front: growing would leave plaintext behind in
            // freed memory.
            chunk: Zeroizing::new(Vec::with_capacity(SEALED_CHUNK)),
            dirty: false,
            unsynced: false,
            unpadded: false,
        }
    }

    /// Points at a different, not yet written blob. The old one is completed
    /// first, because a saved index may still refer to it.
    pub fn replace(&mut self, master: &Key, id: BlobId) -> io::Result<()> {
        self.write_back()?;
        *self = OpenBlob::new(&self.data_dir, master, id);
        Ok(())
    }

    /// Rounds the stored length up, see [`padded`]. Returns whether it wrote.
    pub fn pad(&mut self, valid: u64) -> io::Result<bool> {
        if !self.unpadded || valid == 0 {
            return Ok(false);
        }
        let target = padded(valid);
        for index in (valid - 1) / CHUNK as u64..target.div_ceil(CHUNK as u64) {
            self.load(index, valid)?;
            let len = (target - index * CHUNK as u64).min(CHUNK as u64) as usize;
            if self.chunk.len() < len {
                self.chunk.resize(len, 0);
            }
            self.dirty = true;
        }
        self.write_back()?;
        self.unpadded = false;
        Ok(true)
    }

    /// Hands cached data to Windows and frees the buffer. The data still needs
    /// a `flush` before it is certain to be on disk.
    pub fn park(&mut self) -> io::Result<()> {
        self.write_back()?;
        self.index = None;
        self.chunk = Zeroizing::new(Vec::new());
        Ok(())
    }

    pub fn is_clean(&self) -> bool {
        !self.dirty && !self.unsynced
    }

    pub fn id(&self) -> BlobId {
        self.id
    }

    fn file(&mut self, create: bool) -> io::Result<&File> {
        if self.file.is_none() {
            let path = path(&self.data_dir, &self.id);
            if create {
                fs::create_dir_all(path.parent().expect("blobs live in a subdirectory"))?;
            }
            let open = |write| OpenOptions::new().read(true).write(write).create(create).truncate(false).open(&path);
            let file = match open(true) {
                Err(e) if !create && e.kind() == io::ErrorKind::PermissionDenied => open(false)?,
                r => r?,
            };
            self.file = Some(file);
        }
        Ok(self.file.as_ref().expect("just opened"))
    }

    /// Makes chunk `index` current. `valid` is how much of the file has been
    /// written so far.
    fn load(&mut self, index: u64, valid: u64) -> io::Result<()> {
        if self.index == Some(index) {
            return Ok(());
        }
        self.write_back()?;
        self.index = None;
        let start = index * CHUNK as u64;
        let mut buf = std::mem::take(&mut *self.chunk);
        buf.clear();
        buf.reserve_exact(SEALED_CHUNK);
        if start < valid {
            let wanted = (valid - start).min(CHUNK as u64) as usize;
            buf.resize(SEALED_CHUNK, 0);
            let result = self
                .file(false)
                .and_then(|f| platform::read_at(f, &mut buf, index * SEALED_CHUNK as u64))
                .and_then(|n| {
                    let len = self.cipher.open(index, &mut buf[..n]).ok_or_else(damaged)?.len();
                    if len < wanted { Err(damaged()) } else { Ok(len) }
                });
            match result {
                Ok(len) => {
                    buf.copy_within(NONCE_LEN..NONCE_LEN + len, 0);
                    buf.truncate(len);
                }
                Err(e) => {
                    buf.clear();
                    *self.chunk = buf;
                    return Err(match e.kind() {
                        io::ErrorKind::NotFound => damaged(),
                        _ => e,
                    });
                }
            }
            // Bytes past `valid` are leftovers from before the file shrank.
            buf[wanted..].fill(0);
        }
        *self.chunk = buf;
        self.index = Some(index);
        Ok(())
    }

    pub fn read(&mut self, buf: &mut [u8], offset: u64, size: u64, valid: u64) -> io::Result<usize> {
        let total = size.saturating_sub(offset).min(buf.len() as u64) as usize;
        let mut done = 0;
        while done < total {
            let pos = offset + done as u64;
            if pos >= valid {
                buf[done..total].fill(0);
                break;
            }
            let (index, at) = (pos / CHUNK as u64, (pos % CHUNK as u64) as usize);
            self.load(index, valid)?;
            let n = (CHUNK - at).min(total - done).min((valid - pos) as usize);
            buf[done..done + n].copy_from_slice(&self.chunk[at..at + n]);
            done += n;
        }
        Ok(total)
    }

    /// Writes `data` at `offset` and returns the new `valid` length.
    pub fn write(&mut self, data: &[u8], offset: u64, mut valid: u64) -> io::Result<u64> {
        // Fill any gap so that written data is always contiguous.
        while valid < offset {
            let n = (offset - valid).min(CHUNK as u64 - valid % CHUNK as u64);
            self.put(None, n as usize, valid, valid)?;
            valid += n;
        }
        let mut done = 0;
        while done < data.len() {
            let pos = offset + done as u64;
            let n = (CHUNK - (pos % CHUNK as u64) as usize).min(data.len() - done);
            self.put(Some(&data[done..done + n]), n, pos, valid)?;
            done += n;
            valid = valid.max(pos + n as u64);
        }
        Ok(valid)
    }

    /// Writes `n` bytes (zeros if `src` is `None`) inside a single chunk.
    fn put(&mut self, src: Option<&[u8]>, n: usize, pos: u64, valid: u64) -> io::Result<()> {
        let (index, at) = (pos / CHUNK as u64, (pos % CHUNK as u64) as usize);
        self.load(index, valid)?;
        if self.chunk.len() < at + n {
            self.chunk.resize(at + n, 0);
        }
        match src {
            Some(src) => self.chunk[at..at + n].copy_from_slice(src),
            None => self.chunk[at..at + n].fill(0),
        }
        self.dirty = true;
        self.unpadded = true;
        Ok(())
    }

    /// Must be called when the file shrinks to `valid`, so stale cached bytes
    /// cannot reappear if it later grows again.
    pub fn shrink(&mut self, valid: u64) {
        if let Some(index) = self.index {
            let keep = valid.saturating_sub(index * CHUNK as u64).min(self.chunk.len() as u64) as usize;
            self.chunk[keep..].fill(0);
        }
    }

    fn write_back(&mut self) -> io::Result<()> {
        let (true, Some(index)) = (self.dirty, self.index) else { return Ok(()) };
        let start = index * SEALED_CHUNK as u64;
        // A file that shrank and grew again can have old bytes behind this
        // chunk. A short chunk would run into them, so it is padded to full
        // size. The padding lies beyond `valid` and is never read as data.
        if self.chunk.len() < CHUNK && self.file(true)?.metadata()?.len() > start + (self.chunk.len() + OVERHEAD) as u64
        {
            self.chunk.resize(CHUNK, 0);
        }
        let mut sealed = Vec::with_capacity(SEALED_CHUNK);
        self.cipher.seal(index, &self.chunk, &mut sealed);
        let file = self.file(true)?;
        platform::write_at(file, &sealed, start)?;
        self.dirty = false;
        self.unsynced = true;
        Ok(())
    }

    /// Writes everything cached and waits until it is on disk.
    pub fn flush(&mut self) -> io::Result<()> {
        self.write_back()?;
        if self.unsynced {
            self.file(false)?.sync_data()?;
            self.unsynced = false;
        }
        Ok(())
    }

    /// Gives back disk space that is no longer needed for `valid` bytes.
    pub fn trim(&mut self, valid: u64) -> io::Result<()> {
        let chunks = padded(valid).div_ceil(CHUNK as u64);
        let max = chunks * SEALED_CHUNK as u64;
        if let Some(i) = self.index
            && i >= chunks
        {
            self.index = None;
            self.dirty = false;
        }
        match self.file(false) {
            Ok(f) if f.metadata()?.len() > max => f.set_len(max),
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs thousands of random operations against an in-memory model.
    #[test]
    fn random_access_matches_a_plain_buffer() {
        std::thread::scope(|s| {
            for round in 0..6u8 {
                s.spawn(move || random_round(round));
            }
        });
    }

    fn random_round(round: u8) {
        let dir = tempfile::tempdir().unwrap();
        let master = Key::generate();
        let mut seed = 0x9E37_79B9_7F4A_7C15u64 ^ u64::from(round) << 40;
        let mut rng = |max: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % max
        };
        let id = [round; 16];
        let mut blob = OpenBlob::new(dir.path(), &master, id);
        let mut model: Vec<u8> = Vec::new();
        let mut valid = 0u64;
        for step in 0..600u32 {
            match rng(12) {
                0..=4 => {
                    let at = rng(5 * CHUNK as u64);
                    let data = vec![(step % 251) as u8 + 1; rng(90_000) as usize + 1];
                    valid = blob.write(&data, at, valid).unwrap();
                    let end = at as usize + data.len();
                    if model.len() < end {
                        model.resize(end, 0);
                    }
                    model[at as usize..end].copy_from_slice(&data);
                }
                5 => {
                    // Chunk boundaries and zero are the interesting lengths.
                    let len = match rng(3) {
                        0 => rng(4) * CHUNK as u64,
                        _ => rng(model.len() as u64 + 1),
                    }
                    .min(model.len() as u64);
                    model.truncate(len as usize);
                    valid = valid.min(len);
                    blob.shrink(valid);
                }
                6 => model.resize(model.len() + rng(100_000) as usize, 0),
                7 => {
                    blob.pad(valid).unwrap();
                    blob.flush().unwrap();
                }
                8 => blob.trim(valid).unwrap(),
                9 => {
                    blob.flush().unwrap();
                    blob = OpenBlob::new(dir.path(), &master, id);
                }
                _ => {
                    let at = rng(model.len() as u64 + 10);
                    let mut buf = vec![0xAA; rng(200_000) as usize];
                    let n = blob.read(&mut buf, at, model.len() as u64, valid).unwrap();
                    let want = &model[(at as usize).min(model.len())..];
                    assert_eq!(n, want.len().min(buf.len()));
                    assert!(buf[..n] == want[..n], "round {round} step {step}");
                }
            }
        }
    }

    #[test]
    fn stored_lengths_reveal_only_a_size_class() {
        for len in [1, 1023, 1024, 1025, 65_535, 65_536, 65_537, 3_000_000, u64::from(u32::MAX), 1 << 40] {
            let p = padded(len);
            assert!(p >= len && (p - len) as f64 <= (len.max(1024) as f64 * 0.12).max(1024.0), "{len} -> {p}");
            assert_eq!(padded(p), p);
        }
        let dir = tempfile::tempdir().unwrap();
        let master = Key::generate();
        let stored = |id: u8, len: usize| {
            let src = dir.path().join("src");
            fs::write(&src, vec![id; len]).unwrap();
            let mut ticks = 0;
            let size = encrypt(dir.path(), &master, [id; 16], &File::open(&src).unwrap(), Disk::of(dir.path()), |n| {
                ticks += n;
                Ok(())
            });
            assert_eq!((size.unwrap(), ticks), (len as u64, len as u64));
            // The same file written through the virtual drive looks the same.
            let mut blob = OpenBlob::new(dir.path(), &master, [id + 100; 16]);
            let valid = blob.write(&vec![id; len], 0, 0).unwrap();
            blob.pad(valid).unwrap();
            blob.flush().unwrap();
            let size = |id| fs::metadata(path(dir.path(), &[id; 16])).unwrap().len();
            assert_eq!(size(id), size(id + 100), "length {len}");
            size(id)
        };
        assert_eq!(stored(1, 5), stored(2, 1000));
        assert_eq!(stored(3, 1_000_000), stored(4, 1_000_500));
        assert_eq!(stored(5, 65_536), sealed_len(65_536));
        assert_ne!(stored(6, 65_537), sealed_len(65_537));
    }

    const DISKS: [Disk; 4] = [
        Disk { together: false, direct: false },
        Disk { together: true, direct: false },
        Disk { together: false, direct: true },
        Disk { together: true, direct: true },
    ];

    fn noise(len: u64) -> Vec<u8> {
        let mut x = len | 1;
        let mut words = std::iter::repeat_with(|| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()
        });
        let mut out: Vec<u8> = words.by_ref().take(len as usize / 8 + 1).flatten().collect();
        out.truncate(len as usize);
        out
    }

    /// Whatever the disk allows, the result must be what the virtual drive
    /// reads and writes, and must decrypt to the original.
    #[test]
    fn all_ways_to_write_agree() {
        const WINDOW: u64 = 16 << 20;
        let chunk = CHUNK as u64;
        let sizes = [
            1,
            4095,
            4096,
            4097,
            chunk - 1,
            chunk,
            chunk + 1,
            16 * chunk - 1,
            16 * chunk,
            16 * chunk + 1,
            40 * chunk + 5,
            LARGE - 1,
            LARGE,
            LARGE + 1,
            WINDOW - 1,
            WINDOW,
            WINDOW + 1,
            WINDOW + 4096,
            2 * WINDOW + 3 * chunk + 77,
        ];
        let master = Key::generate();
        std::thread::scope(|s| {
            for disk in DISKS {
                let master = &master;
                s.spawn(move || {
                    let dir = tempfile::tempdir().unwrap();
                    for (i, size) in sizes.into_iter().enumerate() {
                        let id = [i as u8; 16];
                        let plain = noise(size);
                        let src = dir.path().join("src");
                        fs::write(&src, &plain).unwrap();
                        let mut ticks = 0;
                        let n = encrypt(dir.path(), master, id, &File::open(&src).unwrap(), disk, |n| {
                            ticks += n;
                            Ok(())
                        });
                        assert_eq!((n.unwrap(), ticks), (size, size));
                        let stored = path(dir.path(), &id);
                        assert_eq!(fs::metadata(&stored).unwrap().len(), sealed_len(padded(size)));

                        let mut back = vec![0; size as usize];
                        OpenBlob::new(dir.path(), master, id).read(&mut back, 0, size, size).unwrap();
                        assert!(back == plain, "{disk:?}: {size} bytes were stored wrongly");

                        // A file that was extended on the drive ends in zeros.
                        for (size, valid) in [(size, size), (size + 5000, size), (size, size - 1)] {
                            let data = FileData { blob: id, size, valid, ..FileData::empty() };
                            let dst = File::create(dir.path().join("dst")).unwrap();
                            let mut ticks = 0;
                            decrypt(dir.path(), master, &data, &dst, disk, |n| {
                                ticks += n;
                                Ok(())
                            })
                            .unwrap();
                            assert_eq!(ticks, valid);
                            let mut want = plain[..valid as usize].to_vec();
                            want.resize(size as usize, 0);
                            let back = fs::read(dir.path().join("dst")).unwrap();
                            assert!(back == want, "{disk:?}: {valid} of {size} bytes were restored wrongly");
                        }
                        fs::remove_file(stored).unwrap();
                    }
                });
            }
        });
    }

    /// Large files are read in pieces by many threads. None may miss damage.
    #[test]
    fn damage_in_large_files_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let master = Key::generate();
        let id = [1; 16];
        let size = (20 << 20) + 123;
        let src = dir.path().join("src");
        fs::write(&src, noise(size)).unwrap();
        encrypt(dir.path(), &master, id, &File::open(&src).unwrap(), DISKS[3], |_| Ok(())).unwrap();
        let blob = path(dir.path(), &id);
        let good = fs::read(&blob).unwrap();
        // The rest is padding. It is checked after writing, but never read.
        let chunks = (size as usize).div_ceil(CHUNK);
        assert!(good.len() > (chunks + 2) * SEALED_CHUNK);
        // Returns whether all ways to decrypt and to check notice the damage.
        let noticed = |bytes: &[u8]| {
            fs::write(&blob, bytes).unwrap();
            let results = DISKS.map(|disk| {
                let data = FileData { blob: id, size, valid: size, ..FileData::empty() };
                let dst = File::create(dir.path().join("dst")).unwrap();
                let plan = Plan::new(size, disk);
                let file = File::open(&blob).unwrap();
                let checked = verify(&ChunkCipher::new(&master, id), &file, padded(size), plan);
                (decrypt(dir.path(), &master, &data, &dst, disk, |_| Ok(())).is_err(), checked.is_err())
            });
            assert!(results.iter().all(|r| *r == results[0]), "{results:?}");
            results[0]
        };
        assert_eq!(noticed(&good), (false, false));
        for chunk in [0, 63, 64, 255, 256, 300, chunks - 1] {
            let mut bad = good.clone();
            bad[chunk * SEALED_CHUNK + 1000] ^= 1;
            assert_eq!(noticed(&bad), (true, true), "a change in chunk {chunk}");
            let mut bad = good.clone();
            let other = (chunk + 64) % chunks;
            bad.copy_within(other * SEALED_CHUNK..(other + 1) * SEALED_CHUNK, chunk * SEALED_CHUNK);
            assert_eq!(noticed(&bad), (true, true), "a copy of chunk {other} in place of {chunk}");
        }
        for len in [0, SEALED_CHUNK, 256 * SEALED_CHUNK, (chunks - 1) * SEALED_CHUNK + 100] {
            assert_eq!(noticed(&good[..len]), (true, true), "only {len} bytes were left");
        }
        assert_eq!(noticed(&good[..chunks * SEALED_CHUNK]), (false, true), "without padding");
    }

    #[test]
    fn truncation_and_swapping_are_detected() {
        let dir = tempfile::tempdir().unwrap();
        let master = Key::generate();
        let id = [9; 16];
        let mut blob = OpenBlob::new(dir.path(), &master, id);
        let len = 3 * CHUNK as u64;
        blob.write(&vec![7; len as usize], 0, 0).unwrap();
        blob.flush().unwrap();
        drop(blob);
        let file = path(dir.path(), &id);
        let good = fs::read(&file).unwrap();
        let read = || {
            let mut out = vec![0; len as usize];
            OpenBlob::new(dir.path(), &master, id).read(&mut out, 0, len, len)
        };
        assert!(read().is_ok());
        fs::write(&file, &good[..2 * SEALED_CHUNK]).unwrap();
        assert!(read().is_err(), "a missing chunk was not noticed");
        let mut swapped = good.clone();
        swapped[..SEALED_CHUNK].copy_from_slice(&good[SEALED_CHUNK..2 * SEALED_CHUNK]);
        fs::write(&file, &swapped).unwrap();
        assert!(read().is_err(), "a moved chunk was not noticed");
        fs::remove_file(&file).unwrap();
        assert!(read().is_err(), "a missing blob was not noticed");
    }
}
