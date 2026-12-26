//! Checks `docs/FORMAT.md` with an independent implementation of it:
//! `tools/recover.py` has to get everything out of folders that Droplock locked.
//! Skipped without Python and the two packages it needs.

use droplock::crypto::{Kdf, RecoveryKey};
use droplock::vault::{Options, Progress, Vault};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::{env, fs};

const KEY: &str = "0123-4567-89AB-CDEF-GHJK-MNPQ-RSTV-WXYZ";

fn python() -> Command {
    let mut c = Command::new(env::var("DROPLOCK_PYTHON").unwrap_or("python".into()));
    c.arg("-I").env("PYTHONUTF8", "1");
    c
}

fn no_python() -> bool {
    let works = python().args(["-c", "import argon2, cryptography"]).output().is_ok_and(|o| o.status.success());
    assert!(works || env::var_os("DROPLOCK_NEEDS_EVERYTHING").is_none(), "Python or its packages are missing");
    !works
}

/// Runs the tool and returns whether it succeeded and what it said.
fn recover(folder: &Path, to: &Path, secret: &str) -> (bool, String) {
    let tool = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/recover.py");
    let mut c = python();
    c.arg("-X").arg("utf8").arg(tool).arg(folder).arg(to);
    let mut child = c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(format!("{secret}\n").as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned())
}

fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for e in fs::read_dir(dir).unwrap().map(Result::unwrap) {
            let name = e.path().strip_prefix(root).unwrap().to_str().unwrap().to_owned();
            if e.path().is_dir() {
                out.insert(name + "/", Vec::new());
                walk(root, &e.path(), out);
            } else {
                out.insert(name, fs::read(e.path()).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

#[test]
fn an_independent_reader_recovers_everything() {
    if no_python() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("folder");
    fs::create_dir_all(root.join("sub/größer 文件")).unwrap();
    fs::create_dir_all(root.join("empty")).unwrap();
    for (i, size) in [0, 1, 1023, 1025, 65_535, 65_536, 65_537, 300_000, 9_000_000].into_iter().enumerate() {
        let data: Vec<u8> = (0..size).map(|n| (n * 31 + i) as u8).collect();
        fs::write(root.join(["", "sub", "sub/größer 文件"][i % 3]).join(format!("{i}.bin")), data).unwrap();
    }
    let wanted = files(&root);
    let (kdf, key) = (Kdf { memory_kib: 256, passes: 2, lanes: 3 }, RecoveryKey::parse(KEY).unwrap());
    let options = Options { shred: false, place_program: false, sign: false, guard: false };
    // Typed in two different ways that look the same.
    let mut v = Vault::create(&root, "mật khẩu", "", Some(&key), options, kdf).unwrap();
    v.lock(&Progress::default()).unwrap();
    drop(v);
    for (i, secret) in
        ["ma\u{323}\u{302}t kha\u{302}\u{309}u", KEY, "oi23-4567 89ab cdef ghjk mnpq rstv wxyz"].into_iter().enumerate()
    {
        let to = tmp.path().join(format!("out {i}"));
        let (ok, said) = recover(&root, &to, secret);
        assert!(ok, "{said}");
        assert!(files(&to) == wanted, "{secret}: {said}");
    }
    let (ok, said) = recover(&root, &tmp.path().join("no"), "mat khau");
    assert!(!ok && said.contains("not the password"), "{said}");
}

/// The samples must never be replaced: folders like them exist.
#[test]
fn an_independent_reader_opens_old_folders() {
    if no_python() {
        return;
    }
    let samples = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for (version, password, count) in [("v1", "old password", 2), ("v2", "второй password", 3)] {
        for secret in [password, KEY] {
            let tmp = tempfile::tempdir().unwrap();
            let (ok, said) = recover(&samples.join(version), tmp.path(), secret);
            assert!(ok && said.contains(&format!("{count} files recovered")), "{version}: {said}");
            let found = files(tmp.path());
            assert_eq!(found["note.txt"], format!("locked by version {}", &version[1..]).as_bytes());
            assert_eq!(found["sub\\data.bin"], vec![7u8; 70_000]);
        }
    }
}
