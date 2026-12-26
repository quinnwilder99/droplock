//! Tests of the virtual drive. They need WinFsp and are skipped without it.
//!
//! Do not end this program by force. It uses drives that it provides itself, and
//! Windows would hang on them until the next restart. See `tests/powercut.rs`.

#![cfg(feature = "drive")]

use droplock::crypto::Kdf;
use droplock::platform;
use droplock::vault::{Options, Progress, VAULT_DIR, Vault};
use droplock::vfs::Mounted;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const FAST: Kdf = Kdf { memory_kib: 64, passes: 1, lanes: 1 };
const PLAIN: Options = Options { shred: false, place_program: false, sign: false, guard: false };

/// Without WinFsp there is nothing to test, unless everything has to be.
fn no_winfsp() -> bool {
    let missing = !droplock::vfs::available();
    assert!(!missing || std::env::var_os("DROPLOCK_NEEDS_EVERYTHING").is_none(), "WinFsp is not installed");
    missing
}

/// Each test uses its own letter so that they can run side by side.
fn mount(vault: Vault, nth: usize) -> (Mounted, PathBuf) {
    let m = Mounted::new(vault, platform::free_letters()[nth]).unwrap();
    let root = PathBuf::from(m.root());
    for _ in 0..100 {
        if root.exists() {
            return (m, root);
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    panic!("the drive did not appear");
}

fn locked(folder: &Path) -> Vault {
    let mut v = Vault::create(folder, "pw", "", None, PLAIN, FAST).unwrap();
    v.lock(&Progress::default()).unwrap();
    v
}

fn close(m: Mounted) -> Vault {
    let (vault, late) = m.close().map_err(|(_, e)| e).unwrap();
    assert!(late.is_none());
    vault
}

fn blobs(folder: &Path) -> usize {
    let shards = fs::read_dir(folder.join(VAULT_DIR).join("data")).into_iter().flatten().flatten();
    shards.map(|s| fs::read_dir(s.path()).unwrap().count()).sum()
}

#[test]
fn everyday_file_operations() {
    if no_winfsp() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir(tmp.path().join("Docs")).unwrap();
    fs::write(tmp.path().join("Docs/Report.txt"), b"first version").unwrap();
    let (m, d) = mount(locked(tmp.path()), 0);

    assert_eq!(fs::read(d.join("docs/REPORT.TXT")).unwrap(), b"first version");
    fs::write(d.join("Docs/Report.txt"), b"v2").unwrap();
    fs::create_dir_all(d.join("a/b/c")).unwrap();
    fs::write(d.join("a/b/c/PLAINTEXT-NAME.txt"), b"PLAINTEXT-BODY").unwrap();
    // The way Office and most editors save: write aside, then replace.
    fs::write(d.join("Docs/~tmp"), b"v3").unwrap();
    fs::rename(d.join("Docs/~tmp"), d.join("Docs/Report.txt")).unwrap();
    fs::rename(d.join("a/b"), d.join("moved")).unwrap();
    fs::rename(d.join("moved"), d.join("MOVED")).unwrap();
    assert!(fs::remove_dir(d.join("MOVED")).is_err(), "it is not empty");
    fs::remove_dir(d.join("a")).unwrap();
    assert!(OpenOptions::new().write(true).create_new(true).open(d.join("docs/report.txt")).is_err());
    let mut f = OpenOptions::new().append(true).open(d.join("Docs/Report.txt")).unwrap();
    f.write_all(b" appended").unwrap();
    assert_eq!(m.open_files(), ["Docs\\Report.txt"]);
    drop(f);
    let mut names: Vec<_> = fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!(names, ["Docs", "MOVED"]);
    fs::write(d.join("gone.txt"), b"delete me").unwrap();
    fs::remove_file(d.join("gone.txt")).unwrap();

    // Nothing readable reaches the disk while the drive is open.
    std::thread::sleep(std::time::Duration::from_millis(1500));
    for e in walk(&tmp.path().join(VAULT_DIR)) {
        let bytes = fs::read(&e).unwrap_or_default();
        assert!(!bytes.windows(9).any(|w| w == b"PLAINTEXT"), "{e:?}");
    }

    let mut v = close(m);
    assert!(!d.exists());
    assert_eq!(blobs(tmp.path()), 2, "old versions were not cleaned up");
    v.unlock(&Progress::default()).unwrap();
    assert_eq!(fs::read(tmp.path().join("Docs/Report.txt")).unwrap(), b"v3 appended");
    assert_eq!(fs::read(tmp.path().join("MOVED/c/PLAINTEXT-NAME.txt")).unwrap(), b"PLAINTEXT-BODY");
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_owned()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(d).unwrap().flatten() {
            if e.path().is_dir() { stack.push(e.path()) } else { out.push(e.path()) }
        }
    }
    out
}

/// Random reads, writes, truncations and reopens on several files at once,
/// compared with a model, then compared again after the drive is closed.
#[test]
fn random_operations_match_a_model() {
    if no_winfsp() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (m, d) = mount(locked(tmp.path()), 1);
    let models: Vec<Vec<u8>> = std::thread::scope(|s| {
        let d = &d;
        let run = |seed: u64| {
            let mut x = seed * 7919 + 1;
            let mut rng = move |max: u64| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x % max
            };
            let path = d.join(format!("file{seed}"));
            let open = || OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path).unwrap();
            let mut f = open();
            let mut model = Vec::new();
            for step in 0..800u32 {
                match rng(10) {
                    0..=3 => {
                        let at = rng(400_000) as usize;
                        let data = vec![step as u8; rng(100_000) as usize + 1];
                        f.seek(SeekFrom::Start(at as u64)).unwrap();
                        f.write_all(&data).unwrap();
                        if model.len() < at + data.len() {
                            model.resize(at + data.len(), 0);
                        }
                        model[at..at + data.len()].copy_from_slice(&data);
                    }
                    4 => {
                        let len = rng(500_000);
                        f.set_len(len).unwrap();
                        model.resize(len as usize, 0);
                    }
                    5 => f = open(),
                    6 if rng(10) == 0 => f.sync_all().unwrap(),
                    _ => {
                        let at = rng(model.len() as u64 + 1) as usize;
                        let mut buf = vec![0; (rng(150_000) as usize).min(model.len() - at)];
                        f.seek(SeekFrom::Start(at as u64)).unwrap();
                        f.read_exact(&mut buf).unwrap();
                        assert!(buf[..] == model[at..at + buf.len()], "file{seed} differs at step {step}");
                    }
                }
            }
            model
        };
        let threads: Vec<_> = (0..4).map(|seed| s.spawn(move || run(seed))).collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });
    let mut v = close(m);
    v.unlock(&Progress::default()).unwrap();
    for (i, model) in models.iter().enumerate() {
        assert!(fs::read(tmp.path().join(format!("file{i}"))).unwrap() == *model, "file{i} after closing");
    }
}

#[test]
fn many_files_and_metadata_survive() {
    if no_winfsp() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (m, d) = mount(locked(tmp.path()), 2);
    for i in 0..500 {
        fs::write(d.join(format!("n{i}")), format!("content {i}")).unwrap();
    }
    let stamp = platform::filetime(130_000_000_000_000_000);
    OpenOptions::new().write(true).open(d.join("n0")).unwrap().set_modified(stamp).unwrap();
    platform::set_attrs(&d.join("n1"), 0x1 | 0x2).unwrap();
    assert_eq!(fs::read_dir(&d).unwrap().count(), 500);
    drop(close(m));

    let (m, d) = mount(Vault::open(tmp.path(), "pw").unwrap(), 2);
    for i in 0..500 {
        assert_eq!(fs::read_to_string(d.join(format!("n{i}"))).unwrap(), format!("content {i}"));
    }
    assert_eq!(fs::metadata(d.join("n0")).unwrap().modified().unwrap(), stamp);
    assert_eq!(platform::get_attrs(&d.join("n1")).unwrap(), 0x3);
    assert!(OpenOptions::new().write(true).open(d.join("n1")).is_err(), "it is read-only");
    close(m);
}

#[test]
fn tampered_data_reads_as_an_error() {
    if no_winfsp() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a"), vec![1; 200_000]).unwrap();
    let v = locked(tmp.path());
    let blob = walk(&tmp.path().join(VAULT_DIR).join("data")).remove(0);
    let mut bytes = fs::read(&blob).unwrap();
    bytes[70_000] ^= 1;
    fs::write(&blob, bytes).unwrap();
    let (m, d) = mount(v, 3);
    assert!(fs::read(d.join("a")).is_err());
    let mut first = vec![0; 65536];
    fs::File::open(d.join("a")).unwrap().read_exact(&mut first).unwrap();
    assert!(first.iter().all(|b| *b == 1), "undamaged parts stay readable");
    close(m);
}
