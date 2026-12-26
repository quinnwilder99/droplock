//! Judges and suggests passwords. The encryption cannot be broken by guessing
//! keys, so a weak password is what a real attacker would go for.

use crate::crypto::random;
use zeroize::Zeroizing;

/// Guesses per second of a well-funded attacker: about a thousand graphics
/// cards. Each guess needs 512 MB of memory, which limits a card to some
/// hundred guesses per second.
const GUESSES_PER_SECOND: f64 = 1e5;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Refused.
    TooWeak,
    Weak,
    Good,
    Strong,
}

#[derive(Clone, Debug)]
pub struct Strength {
    pub level: Level,
    /// For example "3 days".
    pub time: String,
}

/// `known` are words an attacker would try first, such as the folder's name.
pub fn judge(password: &str, known: &[&str]) -> Strength {
    let log10 = zxcvbn::zxcvbn(password, known).guesses_log10();
    let seconds = 10f64.powf(log10) / GUESSES_PER_SECOND;
    let level = match seconds {
        s if s < 86_400.0 => Level::TooWeak,
        s if s < 86_400.0 * 365.0 * 10.0 => Level::Weak,
        s if s < 86_400.0 * 365.0 * 1e6 => Level::Good,
        _ => Level::Strong,
    };
    Strength { level, time: duration(seconds) }
}

fn duration(seconds: f64) -> String {
    let units = [(60.0, "minutes"), (60.0, "hours"), (24.0, "days"), (365.0, "years")];
    let mut value = seconds;
    let mut name = "seconds";
    for (size, next) in units {
        if value < size * 2.0 {
            break;
        }
        value /= size;
        name = next;
    }
    match value {
        v if v < 1.0 => "less than a second".into(),
        v if v >= 1e6 => "millions of years".into(),
        v => format!("{v:.0} {name}"),
    }
}

/// A random password that can be read aloud and typed: four made-up words
/// with 75 bits of randomness, such as `rofima-tuseka-bodalu-pinevo`.
pub fn suggest() -> Zeroizing<String> {
    const CONSONANTS: &[u8; 16] = b"bdfghjklmnprstvz";
    const VOWELS: &[u8; 5] = b"aeiou";
    let mut out = Zeroizing::new(String::with_capacity(27));
    let mut syllables = 0;
    while syllables < 12 {
        let [r] = random::<1>();
        if r >= 240 {
            continue; // Keeps every syllable equally likely.
        }
        if syllables > 0 && syllables % 3 == 0 {
            out.push('-');
        }
        out.push(CONSONANTS[usize::from(r) % 16] as char);
        out.push(VOWELS[usize::from(r) / 16 % 5] as char);
        syllables += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_passwords_are_refused_and_suggestions_are_strong() {
        for p in ["123456", "password1", "P@ssw0rd!", "qwertyuiop", "iloveyou2", "Photos2024"] {
            assert_eq!(judge(p, &["Photos"]).level, Level::TooWeak, "{p}");
        }
        let mut seen = std::collections::HashSet::new();
        for _ in 0..50 {
            let s = suggest();
            assert_eq!(s.len(), 27);
            assert_eq!(judge(&s, &[]).level, Level::Strong, "{}", *s);
            assert!(seen.insert(s.to_string()));
        }
    }
}
