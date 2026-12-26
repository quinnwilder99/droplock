use std::path::PathBuf;

#[derive(Debug)]
pub enum Error {
    WrongPassword,
    WrongRecoveryKey,
    /// The vault's files were altered, truncated or corrupted.
    Damaged(String),
    /// The vault is open in another Droplock window or on another computer.
    AlreadyOpen,
    /// Nothing was changed because other programs are using these files.
    InUse(Vec<PathBuf>),
    NoSpace {
        needed: u64,
        free: u64,
    },
    Cancelled,
    Io {
        what: String,
        source: std::io::Error,
    },
    Other(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl std::error::Error for Error {}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::WrongPassword => write!(f, "That password is not correct."),
            Error::WrongRecoveryKey => write!(f, "That recovery key does not open this folder."),
            Error::Damaged(why) => write!(f, "The protected data is damaged: {why}."),
            Error::AlreadyOpen => write!(f, "This folder is already open in another Droplock window."),
            Error::InUse(files) => write!(
                f,
                "{} file(s) are open in other programs. Close them and try again. Nothing was changed.",
                files.len()
            ),
            Error::NoSpace { needed, free } => write!(
                f,
                "Not enough free space on this drive: {} needed, {} free. Nothing was lost.",
                human(*needed),
                human(*free)
            ),
            Error::Cancelled => write!(f, "Stopped."),
            Error::Io { what, source } => write!(f, "Could not {what}: {source}"),
            Error::Other(s) => write!(f, "{s}"),
        }
    }
}

/// Adds "Could not <what>" context to I/O errors.
pub trait Context<T> {
    fn context(self, what: impl FnOnce() -> String) -> Result<T>;
}

impl<T> Context<T> for std::io::Result<T> {
    fn context(self, what: impl FnOnce() -> String) -> Result<T> {
        self.map_err(|source| Error::Io { what: what(), source })
    }
}

pub fn human(bytes: u64) -> String {
    let mut v = bytes as f64;
    for unit in ["bytes", "KB", "MB", "GB"] {
        if v < 1024.0 {
            return match (unit, bytes) {
                (_, 1) => "1 byte".into(),
                ("bytes", _) => format!("{bytes} bytes"),
                _ => format!("{v:.1} {unit}"),
            };
        }
        v /= 1024.0;
    }
    format!("{v:.1} TB")
}

/// "1 file" or "2 files".
pub fn files(count: u64) -> String {
    if count == 1 { "1 file".into() } else { format!("{count} files") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_read_well() {
        assert_eq!([0, 1, 1023, 1024, 1 << 30].map(human), ["0 bytes", "1 byte", "1023 bytes", "1.0 KB", "1.0 GB"]);
        assert_eq!([0, 1, 2].map(files), ["0 files", "1 file", "2 files"]);
    }
}
