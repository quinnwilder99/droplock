//! Attacks on Droplock itself: folders prepared by someone who wants to harm
//! the person that opens them.

use droplock::crypto::{Kdf, RecoveryKey};
use droplock::vault::{Options, Progress, VAULT_DIR, Vault};
use std::fs;
use std::path::Path;

const FAST: Kdf = Kdf { memory_kib: 64, passes: 1, lanes: 1 };
const PLAIN: Options = Options { shred: true, place_program: false, sign: false, guard: false };

fn junction(link: &Path, target: &Path) {
    let out = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(link).arg(target).output();
    assert!(out.unwrap().status.success());
}

/// The vault's own work folders are replaced by links to the victim's files.
/// Cleaning them up must not reach through the link.
#[test]
fn planted_links_cannot_destroy_other_files() {
    for place in ["trash", "tmp", r"data\zz", "data"] {
        let victim = tempfile::tempdir().unwrap();
        fs::create_dir(victim.path().join("sub")).unwrap();
        fs::write(victim.path().join("thesis.txt"), b"years of work").unwrap();
        fs::write(victim.path().join("sub/photo.jpg"), b"memories").unwrap();
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("bait.txt"), b"bait").unwrap();
        let mut v = Vault::create(tmp.path(), "pw", "", None, PLAIN, FAST).unwrap();
        v.lock(&Progress::default()).unwrap();
        drop(v);
        let link = tmp.path().join(VAULT_DIR).join(place);
        let _ = fs::remove_dir_all(&link);
        junction(&link, victim.path());

        let result = Vault::open(tmp.path(), "pw").and_then(|mut v| v.unlock(&Progress::default()));
        assert_eq!(
            fs::read(victim.path().join("thesis.txt")).ok().as_deref(),
            Some(&b"years of work"[..]),
            "via {place}"
        );
        assert_eq!(
            fs::read(victim.path().join("sub/photo.jpg")).ok().as_deref(),
            Some(&b"memories"[..]),
            "via {place}"
        );
        assert!(result.is_err(), "a vault with planted links was accepted ({place})");
    }
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap().flatten() {
        let target = to.join(e.file_name());
        if e.path().is_dir() {
            copy_dir(&e.path(), &target);
        } else {
            fs::copy(e.path(), target).unwrap();
        }
    }
}

fn lock_with(root: &Path, options: Options, recovery: Option<&RecoveryKey>) {
    let mut v = Vault::create(root, "pw", "my hint", recovery, options, FAST).unwrap();
    v.lock(&Progress::default()).unwrap();
}

/// Editing the settings beside the data must be noticed, whichever way.
#[test]
fn edited_settings_are_noticed_and_ignored() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(root.join("a.txt"), b"1").unwrap();
    lock_with(root, PLAIN, None);
    let good = fs::read_to_string(root.join(VAULT_DIR).join("vault.json")).unwrap();
    assert!(Vault::open(root, "pw").unwrap().warnings.is_empty());
    let mac = good.lines().find(|l| l.contains("\"mac\"")).unwrap();
    for (what, bad) in [
        ("option", good.replace("\"shred\": true", "\"shred\": false")),
        ("hint", good.replace("my hint", "send your password to evil@example.com")),
        ("removed proof", good.replace(mac, "")),
        ("old version number", good.replace("\"version\": 2", "\"version\": 1").replace(mac, "")),
    ] {
        assert_ne!(good, bad, "{what}");
        fs::write(root.join(VAULT_DIR).join("vault.json"), bad).unwrap();
        let v = Vault::open(root, "pw").unwrap();
        assert_eq!(v.warnings.len(), 1, "{what} was not noticed");
        assert!(v.header.options.shred && v.header.hint.is_empty(), "{what}");
    }
}

/// Someone learns the password, copies the small header file, and the owner
/// changes the password. What is locked afterwards must be out of reach, with
/// and without a recovery key.
#[test]
fn an_old_password_and_header_do_not_open_new_data() {
    for with_key in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::write(root.join("a.txt"), b"1").unwrap();
        let key = with_key.then(RecoveryKey::generate);
        lock_with(root, PLAIN, key.as_ref());
        let dir = root.join(VAULT_DIR);
        let stolen = fs::read(dir.join("vault.json")).unwrap();

        let new_key = with_key.then(RecoveryKey::generate);
        let mut v = Vault::open(root, "pw").unwrap();
        v.change_password("changed", "", new_key.as_ref(), FAST).unwrap();
        v.unlock(&Progress::default()).unwrap();
        fs::write(root.join("new secret.txt"), b"2").unwrap();
        v.lock(&Progress::default()).unwrap();
        drop(v);

        let current = fs::read(dir.join("vault.json")).unwrap();
        fs::write(dir.join("vault.json"), &stolen).unwrap();
        assert!(Vault::open(root, "pw").is_err(), "the stolen header still works");
        fs::write(dir.join("vault.json"), current).unwrap();
        assert_eq!(Vault::open(root, "changed").unwrap().totals().0, 2);
        if let (Some(old), Some(new)) = (key, new_key) {
            assert!(Vault::open_with_recovery(root, &old).is_err());
            assert_eq!(Vault::open_with_recovery(root, &new).unwrap().totals().0, 2);
        }
    }
}

/// Locking again keeps the recovery key working although the master key is new.
#[test]
fn the_recovery_key_survives_key_renewal() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(root.join("a.txt"), b"1").unwrap();
    let key = RecoveryKey::generate();
    lock_with(root, PLAIN, Some(&key));
    for _ in 0..3 {
        let mut v = Vault::open(root, "pw").unwrap();
        v.unlock(&Progress::default()).unwrap();
        v.lock(&Progress::default()).unwrap();
    }
    let mut v = Vault::open_with_recovery(root, &key).unwrap();
    assert!(v.warnings.is_empty());
    assert_eq!(v.unlock(&Progress::default()).unwrap().files, 1);
}

#[test]
fn an_older_copy_has_a_smaller_generation() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(root.join("a.txt"), b"1").unwrap();
    lock_with(root, PLAIN, None);
    let backup = tempfile::tempdir().unwrap();
    copy_dir(&root.join(VAULT_DIR), &backup.path().join(VAULT_DIR));
    let old = Vault::open(root, "pw").unwrap().generation();
    let mut v = Vault::open(root, "pw").unwrap();
    v.unlock(&Progress::default()).unwrap();
    v.lock(&Progress::default()).unwrap();
    assert!(v.generation() > old);
    let restored = Vault::open(backup.path(), "pw").unwrap();
    assert_eq!(restored.generation(), old);
    assert_eq!(restored.id(), v.id());
}

/// Every format must keep opening, forever. The samples must never be replaced:
/// folders like them exist.
#[test]
fn folders_from_earlier_versions_open() {
    let key = RecoveryKey::parse("0123-4567-89AB-CDEF-GHJK-MNPQ-RSTV-WXYZ").unwrap();
    let samples = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for (version, password, hint, count) in
        [("1", "old password", "old hint", 2), ("2", "второй password", "hint für 2", 3)]
    {
        for by_key in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            copy_dir(&samples.join(format!("v{version}")), root);
            let open = || if by_key { Vault::open_with_recovery(root, &key) } else { Vault::open(root, password) };
            let mut v = open().unwrap();
            assert!(v.warnings.is_empty(), "{:?}", v.warnings);
            assert_eq!(v.header.hint, hint);
            assert_eq!(v.check(&Progress::default()).unwrap().files, count);
            v.unlock(&Progress::default()).unwrap();
            assert_eq!(fs::read_to_string(root.join("note.txt")).unwrap(), format!("locked by version {version}"));
            assert_eq!(fs::read(root.join("sub/data.bin")).unwrap(), vec![7u8; 70_000]);
            if version == "2" {
                assert_eq!(fs::read(root.join("note.txt:extra")).unwrap(), b"attached");
                assert_eq!(fs::read(root.join("sub/größer/leer")).unwrap(), b"");
            }
            v.lock(&Progress::default()).unwrap();
            drop(v);
            // Both ways in still work after the upgrade.
            let json = fs::read_to_string(root.join(VAULT_DIR).join("vault.json")).unwrap();
            assert!(json.contains("\"version\": 2"));
            let strengthened = version == "1" && !by_key;
            assert_eq!(json.contains("524288"), strengthened, "the password function was not strengthened");
            assert_eq!(Vault::open(root, password).unwrap().totals().0, count);
            assert_eq!(Vault::open_with_recovery(root, &key).unwrap().totals().0, count);
        }
    }
}
