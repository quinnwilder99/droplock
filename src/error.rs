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
    NoSpace { needed: u64, free: u64 },
    Cancelled,
    Io { what: String, source: std::io::Error },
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
            return if unit == "bytes" { format!("{bytes} bytes") } else { format!("{v:.1} {unit}") };
        }
        v /= 1024.0;
    }
    format!("{v:.1} TB")
}
