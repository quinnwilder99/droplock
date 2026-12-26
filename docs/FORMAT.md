# The Droplock storage format

This document describes everything needed to read a locked folder without Droplock.
[`tools/recover.py`](../tools/recover.py) implements it independently, and
`tests/format.rs` checks that it can read what Droplock writes.

Current version: 2. Droplock also reads version 1.

## Conventions

- `‖` joins byte strings. Integers are little-endian. Text is UTF-8.
- `hex(x)` is lowercase hexadecimal.
- `Seal(key, aad, plain)` is AES-256-GCM (NIST SP 800-38D) with a new random 12-byte
  nonce. The result is `nonce ‖ ciphertext ‖ tag`, 28 bytes longer than `plain`.
- `Derive(key, purpose, context)` is HKDF-SHA256 (RFC 5869) without a salt, with
  `info = "droplock/v1/" ‖ purpose ‖ "/" ‖ context` and 32 bytes of output. The text
  `v1` in it does not change with the format version.

## Files

A locked folder contains a directory called `.droplock`:

| Path | Contents |
|---|---|
| `vault.json` | The header: wrapped keys, hint, settings |
| `index` | The encrypted list of files |
| `data/ab/ab…` | Encrypted contents. The name is the file's 16-byte id in hexadecimal; the directory is its first two digits |
| `vault.bak`, `index.bak` | Copies of the first two |
| `index.next` | Only while the master key is being replaced |
| `lock`, `folder.ico` | Not needed for reading |

## Header

`vault.json` is a JSON object. Fields that matter for reading:

| Field | Meaning |
|---|---|
| `format`, `version` | `"droplock"` and `2` |
| `id` | 16 random bytes, in hexadecimal. Below, `id` means this text |
| `kdf` | `memory_kib`, `passes` and `lanes` for Argon2id |
| `salt` | 16 random bytes, in hexadecimal |
| `password_slot` | The master key, wrapped with the password |
| `recovery_slot` | The master key, wrapped with the recovery key, or `null` |
| `recovery_escrow` | The recovery wrapping key, wrapped with the password, or `null` |
| `mac` | Proof that nobody edited the header |

**With the password.** Normalize it to Unicode NFC. The wrapping key is
Argon2id (RFC 9106, version 0x13, 32 bytes of output) of the password and the 16 bytes
of the salt. Open `password_slot` with it. The associated data is
`droplock/v1/password/{id}/{memory_kib}/{passes}/{lanes}/{salt}`. The result is the
32-byte master key.

Because the settings are part of the associated data, and of the key itself, editing them
only makes the password fail. Droplock refuses more than 1 GiB, 32 passes or 16 lanes.

**With the recovery key.** It is 160 random bits written as 32 characters of Crockford's
base 32 (`0`–`9`, `A`–`Z` without `I`, `L`, `O`, `U`), most significant bits first, with
dashes. Append 12 zero bytes to the 20 bytes. The wrapping key is
`Derive(that, "recovery", id)`. Open `recovery_slot` with the associated data
`droplock/v1/recovery/{id}`.

`recovery_escrow` has the same associated data as `password_slot`, with `escrow` in place
of `password`. It lets Droplock change the master key without asking for the recovery key.

**The proof.** `mac` is `Seal(Derive(master, "header", ""), header, "")`, where `header` is
the JSON object without spaces, with its fields in the stored order and `mac` set to
`null`. The hint and the settings must not be trusted if it is wrong. The files are not
affected by it.

## Index

`index` is `"DLIX" ‖ 0x02 ‖ Seal(Derive(master, "index2", ""), id, plain)`, where `plain` is

```
generation (8 bytes) ‖ length (8 bytes) ‖ body (length bytes) ‖ zeros
```

`generation` grows with every change, which makes it possible to notice an older copy.
The zeros round the size up as described under *Padding*.

`body` is a [postcard](https://postcard.jamesmunns.com/wire-format) message: numbers are
LEB128 varints, and texts, lists and maps start with their length.

```
tree   = next id, map of (id → node)
node   = name, parent id, attributes, created, modified, kind
kind   = 0, map of (name in upper case → id)              a directory
       | 1, blob (16 bytes), size, valid, list of streams a file
stream = name, bytes
```

The root has the id 0 and no name. Times are Windows FILETIME values and attributes are
Windows file attributes. A stream is an NTFS alternate data stream.

A reader must check every name before using it as a path. The folder may have been
prepared by someone else.

## Contents

A file whose `valid` is 0 has no data file. Otherwise its key is
`Derive(master, "file", blob)`, and its contents are split into chunks of 65,536 bytes.
Chunk number *n*, counted from 0, is stored at offset *n* × 65,564 as

```
Seal(key, blob ‖ n (8 bytes), chunk)
```

Only the last chunk may be shorter. A file consists of the first `valid` bytes of these
chunks, followed by zeros up to `size`. Anything after `valid` in the chunks is padding, or
left over from before the file was shortened.

A data file that ends before `valid` is damaged. Since `valid` is part of the
authenticated index, cutting a file off is always noticed.

## Padding

Sizes are rounded up to hide them (the Padmé scheme). For a length *L* > 0, let
*L′* = max(*L*, 1024), *E* = ⌊log₂ *L′*⌋ and *S* = ⌊log₂ *E*⌋ + 1. The stored length is *L′*
rounded up to a multiple of 2^(*E* − *S*), which adds at most 12 %.

## Limits

- **Nonces.** They are random. SP 800-38D allows 2³² of them for one key. Each file has its
  own key, and each chunk uses one nonce whenever it is written. A file on the virtual
  drive would have to be written 2³² chunks' worth, 256 TiB, before the limit, and gets a new
  key when the folder is unlocked and locked again.
- **Replay.** Someone who can write to the disk, and kept a copy from before the files were
  changed on the virtual drive, can put back older chunks of a data file. They are authentic,
  so this is not noticed. Putting back the whole folder is noticed by `generation`, on a computer that
  has seen the newer one. Locking an unlocked folder starts with a new master key, after
  which older copies do not open at all.

## Version 1

- `index` starts with `"DLIX" ‖ 0x01`, uses the key `Derive(master, "index", "")`, and its
  plaintext is only `body`.
- Sizes are not padded, and there is no `mac` and no `recovery_escrow`.

Droplock turns a folder into version 2 when it saves it.
