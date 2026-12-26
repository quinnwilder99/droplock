//! All cryptography lives here.
//!
//! * A random 256-bit master key encrypts everything in a vault.
//! * The master key is stored only in wrapped form: once under a key derived
//!   from the password (Argon2id) and optionally once under a recovery key.
//! * Every file, and the index, uses its own key derived with HKDF-SHA256.
//! * Data is sealed in chunks with AES-256-GCM. The chunk's position and the
//!   blob it belongs to are authenticated, so chunks cannot be reordered,
//!   swapped between files or altered without detection.

use crate::error::{Error, Result};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use ring::aead::{self, LessSafeKey, UnboundKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::mem::MaybeUninit;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const CHUNK: usize = 64 * 1024;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const OVERHEAD: usize = NONCE_LEN + TAG_LEN;
pub const SEALED_CHUNK: usize = CHUNK + OVERHEAD;

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("the operating system's random generator failed");
    b
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    // `from_str_radix` alone would also take "+f".
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) || !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

/// Kept on the heap, so that moving a key does not leave copies on the stack.
pub struct Key(Box<[u8; 32]>);

impl Drop for Key {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Key {
    pub fn generate() -> Self {
        Key(Box::new(random()))
    }

    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(|b| Key(Box::new(b)))
    }

    /// Asks Windows never to write this key to the page file.
    pub fn pinned(self) -> Self {
        crate::platform::keep_in_memory(&*self.0);
        self
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derives an independent sub-key for `purpose` and `context`.
    pub fn derive(&self, purpose: &str, context: &[u8]) -> Key {
        let mut out = Key(Box::new([0; 32]));
        Hkdf::<Sha256>::new(None, &*self.0)
            .expand_multi_info(&[b"droplock/v1/", purpose.as_bytes(), b"/", context], &mut *out.0)
            .expect("32 bytes is a valid HKDF output length");
        out
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new((&*self.0).into())
    }

    /// One-shot authenticated encryption: `nonce || ciphertext || tag`.
    pub fn seal(&self, aad: &[u8], plain: &[u8]) -> Vec<u8> {
        let nonce = random::<NONCE_LEN>();
        let mut out = nonce.to_vec();
        out.extend(
            self.cipher()
                .encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad })
                .expect("message is within AES-GCM limits"),
        );
        out
    }

    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        if sealed.len() < OVERHEAD {
            return None;
        }
        let (nonce, msg) = sealed.split_at(NONCE_LEN);
        self.cipher().decrypt(Nonce::from_slice(nonce), Payload { msg, aad }).ok().map(Zeroizing::new)
    }
}

/// Seals and opens the chunks of a single blob. File contents go through
/// `ring`, which computes the same AES-256-GCM as above several times faster.
pub struct ChunkCipher {
    /// Always initialized. `ring` does not erase its keys, so this is done
    /// here; that needs memory which may lose its value before it is freed.
    key: Box<MaybeUninit<LessSafeKey>>,
    id: [u8; 16],
}

const _: () = assert!(!std::mem::needs_drop::<LessSafeKey>());

impl Drop for ChunkCipher {
    fn drop(&mut self) {
        std::slice::from_mut(&mut *self.key).zeroize();
    }
}

impl ChunkCipher {
    pub fn new(master: &Key, id: [u8; 16]) -> Self {
        let key =
            UnboundKey::new(&aead::AES_256_GCM, master.derive("file", &id).bytes()).expect("the key has 32 bytes");
        ChunkCipher { key: Box::new(MaybeUninit::new(LessSafeKey::new(key))), id }
    }

    fn key(&self) -> &LessSafeKey {
        // SAFETY: initialized in `new` and erased only when dropped.
        unsafe { self.key.assume_init_ref() }
    }

    fn aad(&self, index: u64) -> [u8; 24] {
        let mut aad = [0; 24];
        aad[..16].copy_from_slice(&self.id);
        aad[16..].copy_from_slice(&index.to_le_bytes());
        aad
    }

    /// Replaces `out` with the sealed form of `plain`.
    pub fn seal(&self, index: u64, plain: &[u8], out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(&[0; NONCE_LEN]);
        out.extend_from_slice(plain);
        out.extend_from_slice(&[0; TAG_LEN]);
        self.seal_in_place(index, out);
    }

    /// Seals a chunk whose plaintext is already in the middle of `buf`, with
    /// room for the nonce before it and for the tag after it.
    pub fn seal_in_place(&self, index: u64, buf: &mut [u8]) {
        debug_assert!(buf.len() <= SEALED_CHUNK);
        let nonce = random::<NONCE_LEN>();
        let (head, rest) = buf.split_at_mut(NONCE_LEN);
        let (body, tail) = rest.split_at_mut(rest.len() - TAG_LEN);
        let tag = self
            .key()
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(self.aad(index)),
                body,
            )
            .expect("chunk is within AES-GCM limits");
        head.copy_from_slice(&nonce);
        tail.copy_from_slice(tag.as_ref());
    }

    /// Decrypts `sealed` in place and returns the plaintext part of it.
    pub fn open<'a>(&self, index: u64, sealed: &'a mut [u8]) -> Option<&'a mut [u8]> {
        if sealed.len() < OVERHEAD {
            return None;
        }
        let (nonce, rest) = sealed.split_at_mut(NONCE_LEN);
        let nonce = aead::Nonce::try_assume_unique_for_key(nonce).ok()?;
        self.key().open_in_place(nonce, aead::Aad::from(self.aad(index)), rest).ok()
    }
}

/// Argon2id cost settings, stored next to the wrapped key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kdf {
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
}

impl Kdf {
    pub const DEFAULT: Kdf = Kdf { memory_kib: 512 * 1024, passes: 3, lanes: 4 };

    /// At least the default, and more on fast computers, so that every guess
    /// costs an attacker as much as half a second of four of its cores.
    pub fn for_this_computer() -> Kdf {
        // Timed with a quarter of the memory, to keep the user waiting less.
        let probe = Kdf { memory_kib: Kdf::DEFAULT.memory_kib / 4, passes: 2, ..Kdf::DEFAULT };
        let start = std::time::Instant::now();
        if probe.derive("", &[0; 16]).is_err() {
            return Kdf::DEFAULT;
        }
        let per_pass = start.elapsed().as_secs_f64() / f64::from(probe.passes) * 4.0;
        let passes = (0.5 / per_pass.max(0.001)) as u32;
        Kdf { passes: passes.clamp(Kdf::DEFAULT.passes, 12), ..Kdf::DEFAULT }
    }

    pub fn derive(&self, password: &str, salt: &[u8]) -> Result<Key> {
        // The settings come from a file anyone may have edited. Refuse values
        // that would exhaust memory or hang.
        if self.memory_kib > 1024 * 1024 || self.passes > 32 || self.lanes > 16 {
            return Err(Error::Damaged("the key settings are out of range".into()));
        }
        // Keyboards and input methods can produce the same visible text as
        // different code points. Normalizing makes them the same password.
        let password: Zeroizing<String> = Zeroizing::new(password.nfc().collect());
        let params = argon2::Params::new(self.memory_kib, self.passes, self.lanes, Some(32))
            .map_err(|_| Error::Damaged("the key settings are invalid".into()))?;
        let mut memory = Blocks::new(params.block_count()).ok_or_else(|| {
            Error::Other(format!(
                "This needs {} MB of free memory. Close some programs and try again.",
                self.memory_kib / 1024
            ))
        })?;
        let mut key = Key(Box::new([0; 32]));
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into_with_memory(password.as_bytes(), salt, &mut *key.0, &mut memory)
            .map_err(|e| Error::Other(format!("could not derive the key: {e}")))?;
        Ok(key)
    }
}

/// Memory for the password function, straight from Windows and back to it. It
/// is zero already, and Windows erases it before anyone else gets it, so half a
/// gigabyte does not have to be filled twice. Running out of it is not fatal.
struct Blocks {
    start: std::ptr::NonNull<argon2::Block>,
    count: usize,
}

impl Blocks {
    fn new(count: usize) -> Option<Blocks> {
        let size = count.checked_mul(size_of::<argon2::Block>())?;
        let start = std::ptr::NonNull::new(crate::platform::alloc_pages(size)?.cast())?;
        assert!(start.is_aligned());
        Some(Blocks { start, count })
    }
}

impl AsMut<[argon2::Block]> for Blocks {
    fn as_mut(&mut self) -> &mut [argon2::Block] {
        // SAFETY: owned by this value and large enough. A block is an array of
        // integers, for which zero is valid.
        unsafe { std::slice::from_raw_parts_mut(self.start.as_ptr(), self.count) }
    }
}

impl Drop for Blocks {
    fn drop(&mut self) {
        // SAFETY: came from `alloc_pages` and is not used any more.
        unsafe { crate::platform::free_pages(self.start.as_ptr().cast()) };
    }
}

/// A random 160-bit code that opens a vault when the password is lost.
/// It exists only on the user's paper or file; it is never stored or sent.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKey([u8; 20]);

/// Crockford base32: no I, L, O or U, so handwritten keys survive.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

impl RecoveryKey {
    pub fn generate() -> Self {
        RecoveryKey(random())
    }

    pub fn wrapping_key(&self, vault_id: &[u8]) -> Key {
        // The code is already 160 random bits, so no slow KDF is needed.
        let mut wide = Key(Box::new([0; 32]));
        wide.0[..20].copy_from_slice(&self.0);
        wide.derive("recovery", vault_id)
    }

    pub fn format(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(39));
        for (i, group) in self.0.chunks(5).enumerate() {
            let v = group.iter().fold(0u64, |v, b| v << 8 | u64::from(*b));
            for j in 0..8 {
                if (i > 0 || j > 0) && j % 4 == 0 {
                    out.push('-');
                }
                out.push(ALPHABET[(v >> (35 - 5 * j)) as usize & 31] as char);
            }
        }
        out
    }

    pub fn parse(text: &str) -> Option<Self> {
        let mut key = RecoveryKey([0; 20]);
        let mut acc = 0u64;
        let mut n = 0;
        for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
            let c = match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            let digit = ALPHABET.iter().position(|a| *a as char == c)?;
            acc = acc << 5 | digit as u64;
            n += 1;
            if n > 32 {
                return None;
            }
            if n % 8 == 0 {
                key.0[(n / 8 - 1) * 5..n / 8 * 5].copy_from_slice(&acc.to_be_bytes()[3..]);
                acc = 0;
            }
        }
        (n == 32).then_some(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_is_bound_to_position_and_blob() {
        let master = Key::generate();
        let a = ChunkCipher::new(&master, [1; 16]);
        let b = ChunkCipher::new(&master, [2; 16]);
        let mut sealed = Vec::new();
        a.seal(7, b"hello", &mut sealed);
        assert_eq!(sealed.len(), 5 + OVERHEAD);
        assert!(!sealed.windows(5).any(|w| w == b"hello"));
        assert_eq!(a.open(7, &mut sealed.clone()).unwrap(), b"hello");
        assert!(a.open(8, &mut sealed.clone()).is_none());
        assert!(b.open(7, &mut sealed.clone()).is_none());
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(a.open(7, &mut bad).is_none(), "flip at {i} was not detected");
        }
    }

    /// Two independent implementations have to agree on the stored format.
    #[test]
    fn chunks_are_standard_aes_gcm() {
        let master = Key::generate();
        let ours = ChunkCipher::new(&master, [3; 16]);
        let other = master.derive("file", &[3; 16]);
        for len in [0, 1, 15, 16, 17, 255, 4096, 50_001, CHUNK] {
            let plain: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
            let mut sealed = Vec::new();
            ours.seal(5, &plain, &mut sealed);
            assert_eq!(other.open(&ours.aad(5), &sealed).unwrap()[..], plain[..]);
            assert_eq!(ours.open(6, &mut other.seal(&ours.aad(6), &plain)).unwrap(), &plain[..]);
        }
    }

    /// The reference result for Argon2id from RFC 9106's reference program.
    #[test]
    fn password_function_is_standard_argon2id() {
        let k = Kdf { memory_kib: 65536, passes: 2, lanes: 4 };
        assert_eq!(
            hex(k.derive("password", b"somesalt").unwrap().bytes()),
            "1a9677b0afe81fda7b548895e7a1bfeb8668ffc19a530e37e088a668fab1c02a"
        );
    }

    #[test]
    fn recovery_key_round_trips_and_forgives_typing() {
        for _ in 0..200 {
            let k = RecoveryKey::generate();
            let text = k.format();
            assert_eq!(text.len(), 39);
            assert_eq!(RecoveryKey::parse(&text).unwrap().0, k.0);
            let sloppy = text.to_lowercase().replace('0', "o").replace('1', "l").replace('-', " ");
            assert_eq!(RecoveryKey::parse(&sloppy).unwrap().0, k.0);
        }
        assert!(RecoveryKey::parse("ABCD").is_none());
        assert!(RecoveryKey::parse(&"0".repeat(33)).is_none());
        assert!(RecoveryKey::parse(&"U".repeat(32)).is_none());
    }

    #[test]
    fn the_same_text_typed_differently_is_the_same_password() {
        let k = Kdf { memory_kib: 64, passes: 1, lanes: 1 };
        let one = k.derive("mật khẩu", &[0; 16]).unwrap();
        let two = k.derive("ma\u{323}\u{302}t kha\u{302}\u{309}u", &[0; 16]).unwrap();
        assert_eq!(one.0, two.0);
    }

    #[test]
    fn hostile_kdf_settings_are_refused() {
        let k = Kdf { memory_kib: u32::MAX, passes: 1, lanes: 1 };
        assert!(k.derive("x", &[0; 16]).is_err());
    }

    #[test]
    fn derived_keys_differ_by_purpose_and_context() {
        let m = Key::generate();
        assert_ne!(m.derive("file", b"a").0, m.derive("file", b"b").0);
        assert_ne!(m.derive("file", b"a").0, m.derive("index", b"a").0);
    }
}
