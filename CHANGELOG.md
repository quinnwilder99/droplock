# Changes

## 0.2.0

### Fixed

- A power failure in a bad moment could cost files. On USB sticks and other drives without a
  journal (FAT32, exFAT), an original could be overwritten before its new name was saved, and
  a restored file could be left under a temporary name. On NTFS, a restored file could get
  its real name before its contents were saved.
- If the disk failed in the first moments of locking a folder, the folder could not be locked
  any more.
- Folders on RAM disks and some virtual drives could not be locked.
- Released programs contained the name of the Windows user who built them.

### Added

- *Check the locked files for damage*, without unlocking the folder.
- Droplock opens on computers without a graphics driver, such as virtual machines.
- The computer does not go to sleep while files are being encrypted or decrypted, and
  Windows asks before shutting down.
- The text size and high contrast settings of Windows are followed.
- Internal errors are reported instead of closing the window without a word.
- The storage format is documented, and `tools/recover.py` can read it without Droplock.
- The licenses of all included software, in the settings.
- Builds without the virtual drive, and reproducible builds.

### Changed

- Locking and unlocking are several times faster.

## 0.1.0

First version.
