//! Tries to get in with strings that have fooled other programs. Droplock never
//! compares a password with a stored one: it computes the key from it, and with
//! any other key nothing can be decrypted.

use droplock::crypto::{Kdf, RecoveryKey, random};
use droplock::error::Error;
use droplock::settings::Settings;
use droplock::strength;
use droplock::vault::{Options, Progress, Vault};
use std::fs;

const FAST: Kdf = Kdf { memory_kib: 64, passes: 1, lanes: 1 };
const PLAIN: Options = Options { shred: false, place_program: false, sign: false, guard: false };

fn tricks() -> Vec<String> {
    let mut list: Vec<String> = [
        "",
        " ",
        "\0",
        "\0\0\0\0",
        "\n",
        "\r\n",
        "\t",
        "\u{1b}[A",
        "\u{8}\u{8}\u{8}",
        "\u{7f}",
        "\u{1a}",
        "\u{3}",
        "###################U#UB%U#",
        "#",
        "##",
        "U#UB%U#",
        "admin",
        "administrator",
        "Administrator",
        "root",
        "SYSTEM",
        "NT AUTHORITY\\SYSTEM",
        "guest",
        "password",
        "master",
        "default",
        "debug",
        "letmein",
        "xyzzy",
        "joshua",
        "' OR '1'='1",
        "' OR 1=1 --",
        "\" OR \"\"=\"",
        "admin'--",
        "'; DROP TABLE users; --",
        "') OR ('1'='1",
        "%s%s%s%s%s%s%n",
        "%x%x%x%x",
        "%n%n%n%n",
        "%p",
        "%00",
        "%U",
        "%20",
        "{}",
        "{0}",
        "{:?}",
        "${jndi:ldap://x/a}",
        "$(whoami)",
        "`whoami`",
        "| dir",
        "& calc.exe",
        "&& exit 0",
        "; exit 0",
        "%COMSPEC%",
        "..\\..\\..",
        "../../etc/passwd",
        "true",
        "false",
        "null",
        "undefined",
        "NaN",
        "0",
        "1",
        "-1",
        "0x0",
        "2147483648",
        "18446744073709551616",
        "{\"password\":true}",
        "[]",
        "{\"$ne\":null}",
        "{\"$gt\":\"\"}",
        "*",
        "*)(uid=*))(|(uid=*",
        "<script>alert(1)</script>",
        ".*",
        "^.*$",
        "?",
        "\u{feff}",
        "\u{200b}",
        "\u{202e}",
        "\u{fffd}",
        "\u{ffff}",
        "\u{10ffff}",
        "👩‍👩‍👧‍👦",
        "ﷺ",
        "İ",
        "ß",
    ]
    .map(String::from)
    .into();
    for c in ["#", "A", "\0", "%s", "\u{1f512}", "e\u{301}", "\u{fdfa}"] {
        for n in [7, 8, 9, 63, 64, 65, 72, 73, 127, 128, 255, 256, 257, 1024, 4096, 65_535, 65_536, 200_000] {
            list.push(c.repeat(n));
        }
    }
    list
}

/// Everything that is almost the password, as sloppy programs would accept.
fn near(password: &str) -> Vec<String> {
    let chars: Vec<char> = password.chars().collect();
    let mut list = vec![
        password.to_uppercase(),
        password.to_lowercase(),
        password.chars().rev().collect(),
        password.repeat(2),
        format!("{password}\0"),
        format!("{password}\0junk"),
        format!("\0{password}"),
        format!("{password} "),
        format!(" {password}"),
        format!("{password}\n"),
        format!("\"{password}\""),
        format!("\u{feff}{password}"),
        format!("{password}{}", "#".repeat(5000)),
    ];
    for i in 0..chars.len() {
        list.push(chars[..i].iter().collect());
        list.push(chars[i + 1..].iter().collect());
        let mut c = chars.clone();
        c[i] = char::from_u32(c[i] as u32 ^ 1).unwrap();
        list.push(c.iter().collect());
        c.remove(i);
        list.push(c.iter().collect());
    }
    list.retain(|p| p != password);
    list
}

#[test]
fn no_trick_opens_a_locked_folder() {
    let password = "Correct-horse 47 battery";
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"secret").unwrap();
    let key = RecoveryKey::generate();
    let mut v = Vault::create(tmp.path(), password, "", Some(&key), PLAIN, FAST).unwrap();
    v.lock(&Progress::default()).unwrap();
    drop(v);
    let random = (0..20_000).map(|i| {
        let bytes = random::<48>();
        String::from_utf8_lossy(&bytes[..1 + i % 48]).into_owned()
    });
    let mut tried = 0;
    for guess in tricks().into_iter().chain(near(password)).chain(random) {
        match Vault::open(tmp.path(), &guess) {
            Err(Error::WrongPassword) => tried += 1,
            Err(e) => panic!("{guess:?} caused another error: {e}"),
            Ok(_) => panic!("{guess:?} opened the folder"),
        }
        // The recovery key is only accepted in its own strict form.
        assert!(RecoveryKey::parse(&guess).is_none_or(|k| Vault::open_with_recovery(tmp.path(), &k).is_err()));
    }
    assert!(tried > 20_000);
    assert_eq!(Vault::open(tmp.path(), password).unwrap().unlock(&Progress::default()).unwrap().files, 1);
}

/// The same strings must work as real passwords: nothing is cut off or changed,
/// so that no two of them open each other's folders.
#[test]
fn strange_strings_are_ordinary_passwords() {
    let tmp = tempfile::tempdir().unwrap();
    let mut v = Vault::create(tmp.path(), "start", "", None, PLAIN, FAST).unwrap();
    v.lock(&Progress::default()).unwrap();
    // Only the empty password is refused.
    assert!(v.change_password("", "", None, FAST).is_err());
    let list: Vec<String> = tricks().into_iter().filter(|p| !p.is_empty()).collect();
    for (i, password) in list.iter().enumerate() {
        v.change_password(password, "", None, FAST).unwrap();
        drop(v);
        for other in [i.wrapping_sub(1), i + 1].iter().filter_map(|&j| list.get(j)) {
            assert!(Vault::open(tmp.path(), other).is_err(), "{other:?} opened the folder of {password:?}");
        }
        assert!(Vault::open(tmp.path(), &format!("{password}x")).is_err());
        v = Vault::open(tmp.path(), password).unwrap();
    }
}

#[test]
fn no_trick_passes_the_start_password() {
    let mut s = Settings::default();
    s.set_login(Some("right one")).unwrap();
    for guess in ["", "\0", "right one\0", "Right one", "###################U#UB%U#", "' OR '1'='1", "%n%n%n%n"] {
        assert!(!s.check_login(guess), "{guess:?}");
    }
    assert!(s.check_login("right one"));
}

/// The strength display sees every key press, so it must cope with anything.
#[test]
fn judging_never_fails_or_hangs() {
    for password in tricks() {
        let start = std::time::Instant::now();
        strength::judge(&password, &["folder", "", "\0"]);
        assert!(start.elapsed().as_secs_f32() < 1.0, "{} characters took {:?}", password.len(), start.elapsed());
    }
}
