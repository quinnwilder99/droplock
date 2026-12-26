//! Damaged and malicious files must give an error, never a crash, wrong data or
//! a huge allocation, and nothing may pile up in memory.

use droplock::crypto::{Kdf, random};
use droplock::tree::{FileData, Kind, Meta, ROOT, Tree};
use droplock::vault::{Options, Progress, VAULT_DIR, Vault};
use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static LARGEST: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// How much of an allocation counts as memory in use. The thread pools' library keeps
/// two kinds of records for each thread, and frees those of ended threads only now and
/// then. Their number goes up and down by tens, which would hide a real leak.
fn counted(layout: Layout) -> usize {
    if [2072, 2304].contains(&layout.size()) { 0 } else { layout.size() }
}

// SAFETY: passes everything on to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(counted(layout), Relaxed);
        LARGEST.fetch_max(layout.size(), Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(counted(layout), Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}

const FAST: Kdf = Kdf { memory_kib: 64, passes: 1, lanes: 1 };
const PLAIN: Options = Options { shred: false, place_program: false, sign: false, guard: false };

fn number(below: usize) -> usize {
    (u64::from_le_bytes(random()) % below as u64) as usize
}

fn mutate(bytes: &mut Vec<u8>) {
    for _ in 0..1 + number(4) {
        let at = number(bytes.len().max(1));
        match number(6) {
            _ if bytes.is_empty() => bytes.push(random::<1>()[0]),
            0 => bytes[at] ^= 1 << number(8),
            1 => bytes[at] = [0, 0xff, 0x7f, 0x80, b'"', b'9'][number(6)],
            2 => bytes.truncate(at),
            3 => drop(bytes.splice(at..at, random::<16>())),
            4 => drop(bytes.drain(at..(at + number(40)).min(bytes.len()))),
            _ => {
                let end = (at + 10).min(bytes.len());
                bytes[at..end].fill(0xff);
            }
        }
    }
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        if e.path().is_dir() { files(&e.path(), out) } else { out.push(e.path()) }
    }
}

struct Sample {
    tmp: tempfile::TempDir,
    big: Vec<u8>,
    stored: Vec<(PathBuf, Vec<u8>)>,
}

impl Sample {
    fn new() -> Sample {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let big: Vec<u8> = (0..150_000u32).map(|i| (i * 7) as u8).collect();
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(root.join("a.txt"), b"secret").unwrap();
        fs::write(root.join("sub/b.bin"), &big).unwrap();
        let mut v = Vault::create(root, "pw", "hint", None, PLAIN, FAST).unwrap();
        v.lock(&Progress::default()).unwrap();
        drop(v);
        let mut paths = Vec::new();
        files(&root.join(VAULT_DIR), &mut paths);
        let stored = paths.into_iter().map(|p| (p.clone(), fs::read(&p).unwrap())).collect();
        Sample { tmp, big, stored }
    }

    fn restore(&self) {
        let _ = fs::remove_dir_all(self.tmp.path());
        for (p, bytes) in &self.stored {
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, bytes).unwrap();
        }
    }
}

/// Damages random places again and again. Returns how often it still opened.
fn damage(rounds: usize) -> usize {
    let sample = Sample::new();
    let root = sample.tmp.path();
    let mut opened = 0;
    for _ in 0..rounds {
        sample.restore();
        for _ in 0..1 + number(3) {
            let (path, bytes) = &sample.stored[number(sample.stored.len())];
            let mut bytes = bytes.clone();
            mutate(&mut bytes);
            let kdf = serde_json::from_slice::<serde_json::Value>(&bytes).ok().map(|j| j["kdf"].clone());
            // Costly but allowed key settings would only make this test slow.
            if kdf.is_none_or(|k| k["memory_kib"].as_u64() <= Some(4096)) {
                fs::write(path, bytes).unwrap();
            }
        }
        let Ok(mut v) = Vault::open(root, "pw") else { continue };
        opened += 1;
        let _ = v.unlock(&Progress::default());
        // What comes out is right, or it does not come out.
        for (name, want) in [("a.txt", &b"secret"[..]), ("sub/b.bin", &sample.big)] {
            if let Ok(got) = fs::read(root.join(name)) {
                assert!(got == want, "{name} came out wrong");
            }
        }
        assert!(Vault::open(root, "wrong").is_err());
    }
    opened
}

// One test, because the memory counters see the whole program.
#[test]
fn hostile_files_and_long_use_are_harmless() {
    let opened: usize = std::thread::scope(|s| {
        let threads: Vec<_> = (0..6).map(|_| s.spawn(|| damage(130))).collect();
        threads.into_iter().map(|t| t.join().unwrap()).sum()
    });
    assert!((60..720).contains(&opened), "{opened} of 780 opened");

    // An index from somebody who knows the password, so that it is genuine but evil.
    let mut tree = Tree::default();
    let dir = tree.insert(ROOT, "dir", Meta::default(), Kind::Dir(Default::default())).unwrap();
    for i in 0..20 {
        tree.insert(dir, &format!("file {i}"), Meta::new(0, 1, 2), Kind::File(FileData::empty())).unwrap();
    }
    let good = tree.to_bytes();
    let mut accepted = 0;
    for _ in 0..100_000 {
        let mut bytes = good.clone();
        mutate(&mut bytes);
        if let Ok(t) = Tree::from_bytes(&bytes) {
            accepted += 1;
            t.totals();
            for id in t.dirs().into_iter().chain(t.files().map(|(id, ..)| id)) {
                assert!(t.path(id).iter().all(|n| droplock::tree::is_safe_name(n)));
            }
        }
    }
    assert!(accepted > 500, "{accepted}");
    let largest = LARGEST.load(Relaxed);
    assert!(largest < 16 << 20, "a damaged file caused an allocation of {largest} bytes");

    // Nothing piles up.
    let sample = Sample::new();
    let root = sample.tmp.path();
    let cycle = |n: usize| {
        for _ in 0..n {
            sample.restore();
            assert!(Vault::open(root, "wrong").is_err());
            let mut v = Vault::open(root, "pw").unwrap();
            v.unlock(&Progress::default()).unwrap();
            v.lock(&Progress::default()).unwrap();
        }
        // The threads that did the work may still be ending.
        let settled = (0..10).map(|_| {
            std::thread::sleep(std::time::Duration::from_millis(50));
            LIVE.load(Relaxed)
        });
        settled.min().unwrap()
    };
    let before = cycle(20);
    let after = cycle(60);
    println!("memory in use: {before} bytes, later {after} bytes");
    assert!(after < before + 20_000, "memory in use grew from {before} to {after} bytes");
}
