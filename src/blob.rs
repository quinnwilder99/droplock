//! Encrypted file contents. A blob is a plain sequence of sealed chunks:
//! chunk `i` starts at `i * SEALED_CHUNK` and holds up to `CHUNK` bytes.

use crate::crypto::{CHUNK, ChunkCipher, Key, OVERHEAD, SEALED_CHUNK, hex};
use crate::tree::{BlobId, FileData};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::FileExt;
use std::path::{Path, PathBuf};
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

fn read_full(src: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match src.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Encrypts all of `src` into a new blob, flushes it to disk, then reads it
/// back and authenticates every chunk. Returns the number of plaintext bytes.
/// `tick` is called with the bytes done per chunk and may abort with an error.
pub fn encrypt(
    data_dir: &Path,
    master: &Key,
    id: BlobId,
    src: &mut File,
    mut tick: impl FnMut(u64) -> io::Result<()>,
) -> io::Result<u64> {
    let cipher = ChunkCipher::new(master, id);
    let mut plain = Zeroizing::new(vec![0u8; CHUNK]);
    let mut sealed = Vec::with_capacity(SEALED_CHUNK);
    let mut size = 0u64;
    let mut index = 0u64;
    let mut n = read_full(src, &mut plain)?;
    if n == 0 {
        return Ok(0); // Empty files have no blob.
    }
    let path = path(data_dir, &id);
    fs::create_dir_all(path.parent().expect("blobs live in a subdirectory"))?;
    let mut out = OpenOptions::new().read(true).write(true).create_new(true).open(&path)?;
    let result = (|| {
        while n > 0 {
            size += n as u64;
            if n < CHUNK {
                plain[n..].fill(0);
                n = (padded(size) - index * CHUNK as u64).min(CHUNK as u64) as usize;
            }
            cipher.seal(index, &plain[..n], &mut sealed);
            out.write_all(&sealed)?;
            index += 1;
            tick(size.min(index * CHUNK as u64) - (index - 1) * CHUNK as u64)?;
            n = if size == index * CHUNK as u64 { read_full(src, &mut plain)? } else { 0 };
        }
        plain.fill(0);
        while index * (CHUNK as u64) < padded(size) {
            let n = (padded(size) - index * CHUNK as u64).min(CHUNK as u64) as usize;
            cipher.seal(index, &plain[..n], &mut sealed);
            out.write_all(&sealed)?;
            index += 1;
        }
        out.sync_all()?;
        verify(&cipher, &out, padded(size))?;
        Ok(size)
    })();
    if result.is_err() {
        drop(out);
        let _ = fs::remove_file(&path);
    }
    result
}

fn verify(cipher: &ChunkCipher, file: &File, size: u64) -> io::Result<()> {
    if file.metadata()?.len() != sealed_len(size) {
        return Err(damaged());
    }
    let mut buf = Zeroizing::new(vec![0u8; SEALED_CHUNK]);
    for index in 0..size.div_ceil(CHUNK as u64) {
        let n = read_at_full(file, &mut buf, index * SEALED_CHUNK as u64)?;
        cipher.open(index, &mut buf[..n]).ok_or_else(damaged)?;
    }
    Ok(())
}

fn read_at_full(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match file.seek_read(&mut buf[n..], offset + n as u64) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Decrypts a whole file into `dst`.
pub fn decrypt(
    data_dir: &Path,
    master: &Key,
    data: &FileData,
    dst: &mut File,
    mut tick: impl FnMut(u64) -> io::Result<()>,
) -> io::Result<()> {
    let mut blob = OpenBlob::new(data_dir, master, data.blob);
    let mut buf = Zeroizing::new(vec![0u8; CHUNK]);
    let mut pos = 0;
    while pos < data.valid {
        let n = blob.read(&mut buf, pos, data.size, data.valid)?;
        dst.write_all(&buf[..n])?;
        pos += n as u64;
        tick(n as u64)?;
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
                .and_then(|f| read_at_full(f, &mut buf, index * SEALED_CHUNK as u64))
                .and_then(|n| {
                    let len = self.cipher.open(index, &mut buf[..n]).ok_or_else(damaged)?.len();
                    if len < wanted { Err(damaged()) } else { Ok(len) }
                });
            match result {
                Ok(len) => {
                    buf.copy_within(crate::crypto::NONCE_LEN..crate::crypto::NONCE_LEN + len, 0);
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
        if self.chunk.len() < CHUNK
            && self.file(true)?.metadata()?.len() > start + (self.chunk.len() + OVERHEAD) as u64
        {
            self.chunk.resize(CHUNK, 0);
        }
        let mut sealed = Vec::with_capacity(SEALED_CHUNK);
        self.cipher.seal(index, &self.chunk, &mut sealed);
        let file = self.file(true)?;
        let mut done = 0;
        while done < sealed.len() {
            done += file.seek_write(&sealed[done..], start + done as u64)?;
        }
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
            let size = encrypt(dir.path(), &master, [id; 16], &mut File::open(&src).unwrap(), |n| {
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
