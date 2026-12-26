//! Stands in for [`vfs`](crate::vfs) in builds without the `drive` feature.

use crate::error::{Error, Result};
use crate::vault::Vault;

pub const SUPPORTED: bool = false;

pub fn available() -> bool {
    false
}

/// Never exists.
pub enum Mounted {}

impl Mounted {
    pub fn new(_vault: Vault, _letter: char) -> Result<Mounted> {
        Err(Error::Other("This version of Droplock has no virtual drive.".into()))
    }

    pub fn root(&self) -> String {
        match *self {}
    }

    pub fn open_files(&self) -> Vec<String> {
        match *self {}
    }

    pub fn error(&self) -> Option<String> {
        match *self {}
    }

    #[allow(clippy::result_large_err)]
    pub fn close(self) -> std::result::Result<(Vault, Option<Error>), (Mounted, Error)> {
        match self {}
    }
}
