# Droplock

Droplock is a padlock for folders on Windows. It is a single `.exe`. Copy it into any
folder on any drive, double-click it, and it locks that folder with a password.
Double-click it again to unlock. There is nothing to install.

The contents, names and dates of your files are encrypted, not hidden, so reading the
disk on another computer or as an administrator shows nothing.

## Using it

**Lock.** Copy `Droplock.exe` into the folder and double-click it. Choose a password
and click *Lock*. Droplock refuses passwords that are easy to guess and can suggest a
strong one. Everything in the folder and its subfolders is encrypted in place, and
only `Droplock.exe` stays visible.

**Unlock.** Double-click `Droplock.exe` in the folder and enter the password.

| Choice | What happens | Locking it again |
|---|---|---|
| Unlock the folder | Your files come back | Double-click `Droplock.exe`, same password |
| Unlock and remove the password | Your files come back | Double-click `Droplock.exe`, choose a new password |
| Open as a virtual drive | The folder stays locked; the files appear as a drive | Close Droplock |

The virtual drive needs the free [WinFsp](https://winfsp.dev/rel/) driver on the
computer. The other two choices need nothing. The drive is the safest choice, because the
files are never written to the disk unencrypted by Droplock. It closes by itself when you
lock the screen or are away for 15 minutes, unless a program still has a file open.

**If you forget the password, the files are lost.** To have a way back, tick *Create a
recovery key* when you lock the folder and keep the key on paper.

Droplock does not lock folders that Windows needs, such as `C:\`, `Windows` or your
user folder itself. Started from one of those, or from *Other folders*, it shows a
window where you can drop or choose any folder instead.

**If someone else knows the password,** change it, then unlock and lock the folder once.
Changing it alone is not enough against someone who also kept a copy of the locked
folder's `vault.json`; locking again encrypts everything with a new key.

The password for Droplock itself, in the settings, only keeps people from casually using the
window. Anyone who can use your Windows account can reset it. It is not what locks folders.

**Settings** (under *Other folders*) has the right-click menu for folders, a password for
Droplock itself, when the virtual drive closes by itself, whether the window is hidden
from screenshots, and options for the padlock icon, the copy of Droplock in the folder,
overwriting the originals, and blocking deletion of the encrypted data.

If the computer loses power or Droplock is closed while it works, start it from the
folder again. You can finish or undo; each file is always complete in one form or the
other.

## What it protects against, and what it does not

It protects a folder that is locked, against anyone who has the disk, the USB stick or
an account on the computer. Changes to the encrypted files and to the settings stored with
them are detected and reported. If someone puts an older copy of a locked folder back,
Droplock warns you on a computer where you have used the newer one.

Being an administrator does not help to open a locked folder. There is no master password
and no special case for administrators; without the password or the recovery key, the key
to the files does not exist on the computer. The password is never compared with a stored
one, so there is no check that a special string or an edited file could skip.

No program is impossible to break. Droplock does not protect against:

- **A weak password.** Each guess costs 512 MB of memory and about a second on an
  ordinary computer, but a guessable password can still be found.
- **Malware or another person using your account while a folder is open.** Droplock stops
  ordinary programs from reading its memory, but not a keylogger or an administrator.
  While the *Unlocked* window is open, it keeps the keys for *Lock again*. Close it when
  you do not need it; locking or closing erases them.
- **A fake `Droplock.exe`.** Someone who can write to the folder can replace the program
  with one that steals your password. If the folder was out of your hands, open it with
  your own copy: start that, click *Other folders* and choose the folder. It warns you
  when the program in the folder is a different one.
- **Copies made elsewhere before or while the folder was open.** Examples are backups,
  cloud version history, Windows shadow copies, thumbnails, the page file and temporary
  files of other programs. Overwriting the originals does not reliably clear SSDs and
  USB sticks, which can keep old copies internally. Encrypting the whole disk with
  BitLocker closes these gaps.
- **Someone deleting the folder.** On internal NTFS drives Droplock blocks accidental
  deletion of the encrypted data, but an administrator can override that. Keep backups.

Still visible from outside: the password hint, the number of files, their rough sizes
(rounded up by at most 12%, and to at least 1 KB), and when the encrypted data was last
changed.

Not kept: custom permissions, NTFS compression, and data streams attached to folders.
Links are left as they are and what they point to is not encrypted.

## How it works

A protected folder contains a hidden `.droplock` directory:

| Path | Contents |
|---|---|
| `vault.json` | The master key, wrapped by the password and by the recovery key; the hint; settings |
| `index` | Names, sizes, dates and attributes, encrypted |
| `data/` | The contents of each file, encrypted under a random name |

`vault.bak` and `index.bak` are copies in case the first is damaged.

- A random 256-bit master key encrypts everything. Each time an unlocked folder is locked
  again it gets a new one. Changing the password only wraps the current key again.
- The password key comes from Argon2id (512 MB, 4 lanes, 128-bit salt), after Unicode NFC
  normalization. The number of passes, 3 to 12, is chosen to keep four processor cores
  busy for about half a second.
- `vault.json` is authenticated with a key derived from the master key. If it was edited,
  its settings are ignored and Droplock says so. That can only be checked once the
  password is entered, so do not trust a hint that asks you to do something.
- The recovery key is 160 random bits.
- Each file has its own key, derived with HKDF-SHA256 from the master key and the
  file's random id: info = `droplock/v1/file/` followed by the id.
- Contents are split into 64 KiB chunks. Each is sealed with AES-256-GCM as
  nonce (12 bytes), ciphertext, tag (16 bytes). The file id and the chunk number are
  authenticated, so chunks cannot be moved, swapped or cut off unnoticed.
- Contents and index are padded, so that their exact sizes stay private.
- Links planted inside `.droplock` are refused. System libraries are loaded only from
  `System32`, never from the folder the program is in.
- Memory is erased when it is freed. The program is written in Rust, built with control
  flow guard and overflow checks, and tested with randomly damaged and malicious files.

An original is deleted only after its encrypted copy has been written to disk, read
back and authenticated, and the index that refers to it has been saved. While Droplock
works, hidden files called `.droplock-….tmp` can appear next to yours. If it is interrupted,
it removes them the next time you lock or unlock the folder.

## Building

Needs Rust, the Visual Studio C++ build tools, and LLVM (for `libclang`).

```
cargo test
cargo build --release
```

Folders locked by the first version (format 1) still open, and become format 2 when they
are locked again. The first version cannot open format 2.

The program is `target/release/droplock.exe`. The virtual drive tests are skipped if
WinFsp is not installed.

| File | Purpose |
|---|---|
| `src/crypto.rs` | Keys, password derivation, chunk encryption |
| `src/strength.rs` | Judging and suggesting passwords |
| `src/tree.rs`, `src/blob.rs` | The encrypted index and file contents |
| `src/vault.rs` | Protecting and unprotecting folders, crash safety |
| `src/vfs.rs` | The virtual drive |
| `src/platform.rs` | Windows functions |
| `src/app.rs` | The window |
