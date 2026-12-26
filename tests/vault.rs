//! End-to-end tests of protecting and unprotecting real folders.

use droplock::crypto::{Kdf, RecoveryKey};
use droplock::error::Error;
use droplock::platform;
use droplock::vault::{self, Options, Progress, State, VAULT_DIR, Vault};
use std::collections::BTreeMap;
use std::fs;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;

const FAST: Kdf = Kdf { memory_kib: 64, passes: 1, lanes: 1 };
const PLAIN: Options = Options { shred: false, place_program: false, sign: false, guard: false };
const PW: &str = "correct horse пароль 密码";

type Snapshot = BTreeMap<String, (u32, u64, Option<Vec<u8>>)>;

/// Everything below `root` except Droplock's own files.
fn snapshot(root: &Path) -> Snapshot {
    fn walk(root: &Path, dir: &Path, out: &mut Snapshot) {
        for e in fs::read_dir(dir).unwrap().map(Result::unwrap) {
            let path = e.path();
            let name = path.strip_prefix(root).unwrap().to_str().unwrap().to_owned();
            if name == VAULT_DIR {
                continue;
            }
            let md = fs::symlink_metadata(&path).unwrap();
            let data = md.is_file().then(|| fs::read(&path).unwrap());
            out.insert(name, (md.file_attributes(), md.last_write_time(), data));
            if md.is_dir() {
                walk(root, &path, out);
            }
        }
    }
    let mut out = Snapshot::new();
    walk(root, root, &mut out);
    out
}

/// Like `assert_eq!`, without printing megabytes of file contents.
fn same(after: &Snapshot, before: &Snapshot) {
    assert_eq!(after.keys().collect::<Vec<_>>(), before.keys().collect::<Vec<_>>());
    for (name, b) in before {
        let a = &after[name];
        assert_eq!((a.0, a.1), (b.0, b.1), "attributes or time of {name}");
        assert!(a.2 == b.2, "contents of {name}");
    }
}

fn put(root: &Path, name: &str, data: &[u8]) -> PathBuf {
    let path = root.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, data).unwrap();
    path
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x as u8
    };
    (0..len).map(|_| next()).collect()
}

fn sample(root: &Path) {
    put(root, "empty.txt", b"");
    put(root, "hello.txt", b"TOP-SECRET-MARKER hello");
    put(root, "exact chunk.bin", &noise(65536, 3));
    put(root, "chunk plus one.bin", &noise(65537, 4));
    put(root, "large.bin", &noise(3_000_000, 5));
    put(root, "deep/a/b/c/Ünïcödé 文件 🎉.txt", "ключ".as_bytes());
    put(root, "deep/.hidden", b"x");
    fs::create_dir_all(root.join("empty dir/inner")).unwrap();
    let ro = put(root, "deep/readonly.txt", b"cannot touch this");
    platform::set_attrs(&ro, 0x1 | 0x2).unwrap();
    platform::set_attrs(&root.join("deep/a"), 0x1).unwrap();
}

fn create(root: &Path, options: Options) -> Vault {
    Vault::create(root, PW, "a hint", None, options, FAST).unwrap()
}

fn lock(root: &Path, options: Options) {
    let report = create(root, options).lock(&Progress::default()).unwrap();
    assert!(report.problems.is_empty(), "{:?}", report.problems);
}

fn unlock(root: &Path) -> vault::Report {
    let mut v = Vault::open(root, PW).unwrap();
    v.unlock(&Progress::default()).unwrap()
}

fn all_bytes(dir: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_owned()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(d).unwrap().map(Result::unwrap) {
            out.extend(e.file_name().to_str().unwrap().as_bytes());
            if e.path().is_dir() { stack.push(e.path()) } else { out.extend(fs::read(e.path()).unwrap()) }
        }
    }
    out
}

#[test]
fn round_trip_restores_everything_and_hides_everything() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    sample(root);
    let before = snapshot(root);
    lock(root, PLAIN);

    assert!(snapshot(root).is_empty(), "something readable was left behind");
    assert_eq!(vault::inspect(root).unwrap().unwrap().state, State::Locked);
    let raw = all_bytes(root);
    for secret in ["TOP-SECRET-MARKER", "hello.txt", "ключ", "deep", "large.bin", PW] {
        assert!(!raw.windows(secret.len()).any(|w| w == secret.as_bytes()), "{secret} is visible");
    }

    let report = unlock(root);
    assert!(report.problems.is_empty() && report.notes.is_empty(), "{report:?}");
    same(&snapshot(root), &before);

    // Temporary mode: lock again with the same password, then end protection.
    let mut v = Vault::open(root, PW).unwrap();
    assert_eq!(v.header.state, State::Open);
    v.lock(&Progress::default()).unwrap();
    assert!(snapshot(root).is_empty());
    v.unlock(&Progress::default()).unwrap();
    v.remove().unwrap();
    same(&snapshot(root), &before);
    assert!(!root.join(VAULT_DIR).exists());
}

#[test]
fn wrong_secrets_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    put(root, "a", b"1");
    let key = RecoveryKey::generate();
    Vault::create(root, PW, "", Some(&key), PLAIN, FAST).unwrap().lock(&Progress::default()).unwrap();
    assert!(matches!(Vault::open(root, "nope"), Err(Error::WrongPassword)));
    assert!(matches!(Vault::open(root, ""), Err(Error::WrongPassword)));
    let other = RecoveryKey::generate();
    assert!(matches!(Vault::open_with_recovery(root, &other), Err(Error::WrongRecoveryKey)));

    // The recovery key opens the folder and can set a new password.
    let new_key = RecoveryKey::generate();
    let mut v = Vault::open_with_recovery(root, &key).unwrap();
    v.change_password("new password", "new hint", Some(&new_key), FAST).unwrap();
    drop(v);
    assert!(matches!(Vault::open(root, PW), Err(Error::WrongPassword)));
    assert!(matches!(Vault::open_with_recovery(root, &key), Err(Error::WrongRecoveryKey)));
    drop(Vault::open_with_recovery(root, &new_key).unwrap());
    let mut v = Vault::open(root, "new password").unwrap();
    assert_eq!(v.header.hint, "new hint");
    v.unlock(&Progress::default()).unwrap();
    assert_eq!(fs::read(root.join("a")).unwrap(), b"1");
}

#[test]
fn editing_the_header_cannot_weaken_it() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    put(root, "a", b"1");
    lock(root, PLAIN);
    let file = root.join(VAULT_DIR).join("vault.json");
    let good = fs::read_to_string(&file).unwrap();
    for (from, to) in [("\"passes\": 1", "\"passes\": 2"), ("\"memory_kib\": 64", "\"memory_kib\": 128")] {
        assert!(good.contains(from));
        fs::write(&file, good.replace(from, to)).unwrap();
        assert!(Vault::open(root, PW).is_err());
    }
    // A destroyed header is replaced by its backup.
    fs::write(&file, b"garbage").unwrap();
    assert!(Vault::open(root, PW).is_ok());
}

#[test]
fn damage_is_reported_and_other_files_survive() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for i in 0..10 {
        put(root, &format!("{i}.txt"), &noise(1000 + i, i as u64 + 1));
    }
    let before = snapshot(root);
    lock(root, PLAIN);
    let shard = fs::read_dir(root.join(VAULT_DIR).join("data")).unwrap().next().unwrap().unwrap().path();
    let victim = fs::read_dir(shard).unwrap().next().unwrap().unwrap().path();
    let mut bytes = fs::read(&victim).unwrap();
    bytes[500] ^= 1;
    fs::write(&victim, bytes).unwrap();
    // The main index is destroyed as well; the copy takes over.
    fs::write(root.join(VAULT_DIR).join("index"), b"garbage").unwrap();

    let mut v = Vault::open(root, PW).unwrap();
    assert!(v.from_backup);
    let report = v.unlock(&Progress::default()).unwrap();
    assert_eq!((report.files, report.problems.len()), (9, 1), "{report:?}");
    let after = snapshot(root);
    assert_eq!(after.len(), 9);
    assert!(after.iter().all(|(k, v)| before[k] == *v));
    assert!(victim.exists(), "the damaged file's data must be kept");
    assert!(v.remove().is_err(), "protection cannot end while a file is missing");
}

#[test]
fn files_in_use_stop_the_lock_before_anything_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    sample(root);
    let before = snapshot(root);
    let held = fs::OpenOptions::new().read(true).share_mode(1).open(root.join("hello.txt")).unwrap();
    let mut v = create(root, PLAIN);
    match v.lock(&Progress::default()) {
        Err(Error::InUse(files)) => assert!(files.len() == 1 && files[0].ends_with("hello.txt")),
        r => panic!("{r:?}"),
    }
    drop(held);
    assert_eq!(snapshot(root), before);
    v.remove().unwrap();
    assert!(!root.join(VAULT_DIR).exists());
}

#[test]
fn a_failed_second_lock_keeps_the_password() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    put(root, "a.txt", b"1");
    lock(root, PLAIN);
    let mut v = Vault::open(root, PW).unwrap();
    v.unlock(&Progress::default()).unwrap();
    let held = fs::OpenOptions::new().read(true).share_mode(1).open(root.join("a.txt")).unwrap();
    assert!(matches!(v.lock(&Progress::default()), Err(Error::InUse(_))));
    assert_eq!(v.header.state, State::Open);
    drop(held);
    v.lock(&Progress::default()).unwrap();
    drop(v);
    assert_eq!(unlock(root).files, 1);
}

#[test]
fn a_password_can_be_forgotten_only_while_unlocked() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    put(root, "a.txt", b"1");
    lock(root, Options { guard: true, ..PLAIN });
    assert!(vault::forget_password(root).is_err());
    // Editing the unauthenticated state does not help while data is left.
    for name in ["vault.json", "vault.bak"] {
        let file = root.join(VAULT_DIR).join(name);
        let text = fs::read_to_string(&file).unwrap().replace("\"locked\"", "\"open\"");
        fs::write(&file, text).unwrap();
    }
    assert!(vault::forget_password(root).is_err());
    assert_eq!(unlock(root).files, 1);
    vault::forget_password(root).unwrap();
    assert!(!root.join(VAULT_DIR).exists());
    assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"1");
}

#[test]
fn a_vault_opens_only_once() {
    let tmp = tempfile::tempdir().unwrap();
    put(tmp.path(), "a", b"1");
    lock(tmp.path(), PLAIN);
    let _first = Vault::open(tmp.path(), PW).unwrap();
    assert!(matches!(Vault::open(tmp.path(), PW), Err(Error::AlreadyOpen)));
}

#[test]
fn new_files_in_a_locked_folder_never_overwrite_or_vanish() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    put(root, "notes.txt", b"old");
    put(root, "docs/x.txt", b"x");
    lock(root, PLAIN);
    // Someone drops files with the same names into the locked folder.
    put(root, "notes.txt", b"new");
    put(root, "docs", b"now a file");
    let report = unlock(root);
    assert_eq!(report.notes.len(), 2, "{report:?}");
    assert_eq!(fs::read(root.join("notes.txt")).unwrap(), b"new");
    assert_eq!(fs::read(root.join("notes (restored).txt")).unwrap(), b"old");
    assert_eq!(fs::read(root.join("docs")).unwrap(), b"now a file");
    assert_eq!(fs::read(root.join("docs (restored)/x.txt")).unwrap(), b"x");
}

#[test]
fn locking_again_adds_new_files_and_keeps_the_newest_version() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    put(root, "same.txt", b"old");
    put(root, "keep.txt", b"keep");
    lock(root, PLAIN);
    put(root, "SAME.txt", b"newer");
    put(root, "added/new.txt", b"added");
    let mut v = Vault::open(root, PW).unwrap();
    v.lock(&Progress::default()).unwrap();
    assert_eq!(v.totals().0, 3);
    v.unlock(&Progress::default()).unwrap();
    assert_eq!(fs::read(root.join("same.txt")).unwrap(), b"newer");
    assert_eq!(fs::read(root.join("keep.txt")).unwrap(), b"keep");
    assert_eq!(fs::read(root.join("added/new.txt")).unwrap(), b"added");
}

#[test]
fn streams_links_and_hard_links() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mark = b"[ZoneTransfer]\r\nZoneId=3\r\n";
    let f = put(root, "download.exe", b"MZ");
    fs::write(format!("{}:Zone.Identifier", f.display()), mark).unwrap();
    // A junction must not be followed.
    let far = put(outside.path(), "far.txt", b"do not touch");
    let link = root.join("link");
    let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(outside.path()).output();
    assert!(made.unwrap().status.success());
    // Shredding must not destroy the other name of a hard link.
    let shared = put(outside.path(), "shared.txt", b"shared content");
    fs::hard_link(&shared, root.join("shared.txt")).unwrap();

    let mut v = create(root, Options { shred: true, ..PLAIN });
    let report = v.lock(&Progress::default()).unwrap();
    assert_eq!(report.notes.len(), 2, "{report:?}");
    assert_eq!(fs::read(&far).unwrap(), b"do not touch");
    assert_eq!(fs::read(&shared).unwrap(), b"shared content");
    assert!(link.exists() && !f.exists());
    v.unlock(&Progress::default()).unwrap();
    assert_eq!(fs::read(format!("{}:Zone.Identifier", f.display())).unwrap(), mark);
    assert_eq!(fs::read(root.join("shared.txt")).unwrap(), b"shared content");
}

#[test]
fn guard_sign_and_program() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &tmp.path().join("folder with spaces");
    put(root, "desktop.ini", b"[.ShellClassInfo]\r\nInfoTip=mine\r\n");
    put(root, "a.txt", b"1");
    let before = snapshot(root);
    lock(root, Options::default());
    assert!(root.join(vault::PROGRAM).exists());
    assert!(fs::read_to_string(root.join("desktop.ini")).unwrap().contains("folder.ico"));
    if platform::can_guard(root) {
        assert!(fs::remove_dir_all(root.join(VAULT_DIR)).is_err(), "the data could be deleted");
        assert!(fs::remove_file(root.join(VAULT_DIR).join("index")).is_err());
    }
    let mut v = Vault::open(root, PW).unwrap();
    v.change_password("other", "", None, FAST).unwrap();
    drop(v);
    let mut v = Vault::open(root, "other").unwrap();
    let report = v.unlock(&Progress::default()).unwrap();
    assert!(report.problems.is_empty(), "{report:?}");
    v.remove().unwrap();
    assert_eq!(snapshot(root), before);
}

#[test]
fn cancelling_loses_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    sample(root);
    let before = snapshot(root);
    let mut v = create(root, PLAIN);
    let p = Progress::default();
    std::thread::scope(|s| {
        s.spawn(|| {
            while p.done_bytes.load(Relaxed) < 200_000 {
                std::hint::spin_loop();
            }
            p.cancel.store(true, Relaxed);
        });
        let r = v.lock(&p);
        assert!(matches!(r, Err(Error::Cancelled) | Ok(_)), "{r:?}");
    });
    v.unlock(&Progress::default()).unwrap();
    v.remove().unwrap();
    let after = snapshot(root);
    let contents = |s: &Snapshot| s.iter().map(|(k, v)| (k.clone(), v.2.clone())).collect::<Vec<_>>();
    assert_eq!(contents(&after), contents(&before));
}

#[test]
fn dangerous_and_nested_folders_are_refused() {
    for var in ["SystemRoot", "USERPROFILE", "ProgramFiles", "APPDATA"] {
        let dir = PathBuf::from(std::env::var_os(var).unwrap());
        assert!(platform::refuse_reason(&fs::canonicalize(&dir).unwrap()).is_some(), "{var}");
        assert!(platform::refuse_reason(&fs::canonicalize(dir.parent().unwrap()).unwrap()).is_some(), "{var}/..");
    }
    let tmp = tempfile::tempdir().unwrap();
    let inner = tmp.path().join("inner");
    put(&inner, "a", b"1");
    lock(&inner, PLAIN);
    assert!(create(tmp.path(), PLAIN).lock(&Progress::default()).is_err());
    let data = inner.join(VAULT_DIR);
    assert!(Vault::create(&data, PW, "", None, PLAIN, FAST).is_err());
    assert_eq!(unlock(&inner).files, 1);
}

/// Not a test by itself: the process that `killed_at_any_moment` kills.
#[test]
fn child_process() {
    let Some(root) = std::env::var_os("DROPLOCK_TEST_ROOT").map(PathBuf::from) else { return };
    let mut v = Vault::open(&root, PW).unwrap();
    println!("ready");
    loop {
        v.lock(&Progress::default()).unwrap();
        v.unlock(&Progress::default()).unwrap();
    }
}

/// Kills a process that is locking and unlocking, at random moments, and
/// checks that every file can always be recovered intact.
#[test]
fn killed_at_any_moment() {
    std::thread::scope(|s| {
        for worker in 0..4u64 {
            s.spawn(move || {
                let tmp = tempfile::tempdir().unwrap();
                let root = tmp.path();
                for i in 0..150 {
                    put(root, &format!("d{}/f{i}.bin", i % 5), &noise(i * 800, i as u64 + 1));
                }
                // Large files are processed in another way.
                put(root, "large.bin", &noise(18 << 20, 5));
                let contents = |s: Snapshot| s.into_iter().map(|(k, v)| (k, v.2)).collect::<BTreeMap<_, _>>();
                let before = contents(snapshot(root));
                drop(create(root, Options { shred: true, ..PLAIN }));
                let (mut busy, mut partial) = (0, 0);
                for round in 0..12u64 {
                    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                        .args(["child_process", "--exact", "--nocapture"])
                        .env("DROPLOCK_TEST_ROOT", root)
                        .stdout(std::process::Stdio::piped())
                        .spawn()
                        .unwrap();
                    let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
                    let mut line = String::new();
                    while !line.contains("ready") {
                        line.clear();
                        assert!(std::io::BufRead::read_line(&mut out, &mut line).unwrap() > 0);
                    }
                    let wait = noise(8, worker * 100 + round + 7).iter().map(|b| u64::from(*b)).sum::<u64>() % 400;
                    std::thread::sleep(std::time::Duration::from_millis(wait));
                    child.kill().unwrap();
                    child.wait().unwrap();

                    let mut v = Vault::open(root, PW).unwrap();
                    let n = v.totals().0;
                    busy += u64::from(v.header.state == State::Busy);
                    partial += u64::from(n > 0 && v.header.state == State::Busy);
                    if round % 2 == 0 {
                        v.lock(&Progress::default()).unwrap();
                        assert_eq!(v.totals().0, 151);
                    }
                    let report = v.unlock(&Progress::default()).unwrap();
                    assert!(report.problems.is_empty() && report.notes.is_empty(), "{report:?}");
                    assert_eq!(contents(snapshot(root)), before, "worker {worker} round {round} after {wait} ms");
                }
                println!(
                    "worker {worker}: {busy} of 12 kills landed mid-operation, {partial} with files on both sides"
                );
            });
        }
    });
}
