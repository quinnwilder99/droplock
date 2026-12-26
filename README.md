# Droplock

Droplock is a padlock for folders on Windows. It is a single `.exe`. Copy it into any
folder on any drive, double-click it, and it locks that folder with a password.
Double-click it again to unlock. There is nothing to install.

The contents, names and dates of your files are encrypted, not hidden, so reading the
disk on another computer or as an administrator shows nothing.

## Using it

**Lock.** Copy `Droplock.exe` into the folder and double-click it. Choose a password
and click *Lock*. Everything in the folder and its subfolders is encrypted in place, and
only `Droplock.exe` stays visible.

**Unlock.** Double-click `Droplock.exe` in the folder and enter the password.

| Choice | What happens | Locking it again |
|---|---|---|
| Unlock the folder | Your files come back | Double-click `Droplock.exe`, same password |
| Unlock and remove the password | Your files come back | Double-click `Droplock.exe`, choose a new password |
| Open as a virtual drive | The folder stays locked; the files appear as a drive | Close Droplock |

The virtual drive needs the free [WinFsp](https://winfsp.dev/rel/) driver on the
computer. The other two choices need nothing.

**If you forget the password, the files are lost.** To have a way back, tick *Create a
recovery key* when you lock the folder and keep the key on paper.

Droplock does not lock folders that Windows needs, such as `C:\`, `Windows` or your
user folder itself. Started from one of those, or from *Other folders*, it shows a
window where you can drop or choose any folder instead.

**Settings** (under *Other folders*) has the right-click menu for folders, a password for
Droplock itself, and options for the padlock icon, the copy of Droplock in the folder,
overwriting the originals, and blocking deletion of the encrypted data.

If the computer loses power or Droplock is closed while it works, start it from the
folder again. You can finish or undo; each file is always complete in one form or the
other.

## What it protects against, and what it does not

It protects a folder that is locked, against anyone who has the disk, the USB stick or
an account on the computer. Changes to the encrypted files are detected and reported.

It does not protect against:

- **A weak password.** Each guess costs 256 MB of memory and a noticeable fraction of a
  second, but a short or common password can still be found.
- **Malware or another person using your account while a folder is open.**
- **Copies made elsewhere before or while the folder was open.** Examples are backups,
  cloud version history, Windows shadow copies, thumbnails, the page file and temporary
  files of other programs. Overwriting the originals does not reliably clear SSDs and
  USB sticks, which can keep old copies internally. Encrypting the whole disk with
  BitLocker closes these gaps.
- **Someone deleting the folder.** On internal NTFS drives Droplock blocks accidental
  deletion of the encrypted data, but an administrator can override that. Keep backups.
- **An older copy being put back.** Someone who can write to the disk can replace the
  encrypted data with an earlier version of itself.

Still visible from outside: the password hint, the number of files, their approximate
sizes, and when the encrypted data was last changed.

Not kept: custom permissions, NTFS compression, and data streams attached to folders.
Links are left as they are and what they point to is not encrypted.

## How it works

A protected folder contains a hidden `.droplock` directory:

| Path | Contents |
|---|---|
| `vault.json` | The master key, wrapped by the password and by the recovery key; the hint |
| `index` | Names, sizes, dates and attributes, encrypted |
| `data/` | The contents of each file, encrypted under a random name |

`vault.bak` and `index.bak` are copies in case the first is damaged.

- A random 256-bit master key encrypts everything. Changing the password only wraps
  that key again.
- The password key comes from Argon2id (256 MB, 3 passes, 4 lanes, 128-bit salt), after
  Unicode NFC normalization.
- The recovery key is 160 random bits.
- Each file has its own key, derived with HKDF-SHA256 from the master key and the
  file's random id: info = `droplock/v1/file/` followed by the id.
- Contents are split into 64 KiB chunks. Each is sealed with AES-256-GCM as
  nonce (12 bytes), ciphertext, tag (16 bytes). The file id and the chunk number are
  authenticated, so chunks cannot be moved, swapped or cut off unnoticed.

An original is deleted only after its encrypted copy has been written to disk, read
back and authenticated, and the index that refers to it has been saved.

## Building

Needs Rust, the Visual Studio C++ build tools, and LLVM (for `libclang`).

```
cargo test
cargo build --release
```

The program is `target/release/droplock.exe`. The virtual drive tests are skipped if
WinFsp is not installed.

| File | Purpose |
|---|---|
| `src/crypto.rs` | Keys, password derivation, chunk encryption |
| `src/tree.rs`, `src/blob.rs` | The encrypted index and file contents |
| `src/vault.rs` | Protecting and unprotecting folders, crash safety |
| `src/vfs.rs` | The virtual drive |
| `src/platform.rs` | Windows functions |
| `src/app.rs` | The window |
