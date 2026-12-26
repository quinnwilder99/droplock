# Security

## Reporting a problem

Please do not open a public issue for a security problem. Use **Report a vulnerability**
on the *Security* page of this repository, which only the maintainers can read. Say which
version you used, what you did, and what happened. A locked test folder with a throwaway
password helps.

Only the latest version gets fixes.

## What Droplock promises

Someone who has a locked folder, but neither its password nor its recovery key,

1. cannot read the contents, names, dates or exact sizes of the files,
2. cannot change a file, or swap two, without Droplock reporting it when they are read. The
   one exception is [putting back an older version](docs/FORMAT.md#limits),
3. gains nothing from being an administrator, from another operating system, or from
   editing Droplock or the files in the folder.

And whatever happens to the computer while Droplock works, each file is complete in one
form or the other.

Something that breaks one of these is a security problem. The
[README](README.md#what-it-protects-against-and-what-it-does-not) lists what is outside of
them, such as malware on the computer while a folder is open.

## How each threat is handled

| Threat | Defence | Checked by |
|---|---|---|
| Guessing the password | Argon2id with 512 MiB, at least 3 passes; weak passwords refused | `tests/passwords.rs` |
| Trick passwords, edited header | Nothing is compared: a wrong password gives a wrong key | `tests/passwords.rs`, `src/vault.rs` |
| Changed, moved or shortened data | AES-256-GCM over each chunk, its position and its file | `src/blob.rs`, `src/crypto.rs`, `tests/robust.rs` |
| An old copy of the folder put back | Counter in the encrypted index, compared with the last one seen | `tests/hostile.rs` |
| A prepared folder that attacks the reader | Limits on every size, names checked, links refused | `tests/hostile.rs`, `tests/robust.rs` |
| Fake libraries next to the program | Libraries only from System32; the rest is loaded late | `tests/program.rs` |
| Other programs reading the memory | Access denied to other programs of the user; memory erased when freed; no crash dumps | by hand, see below |
| Power failure, disk errors, crash | Order of writing; nothing deleted before its replacement is safe | `tests/powercut.rs`, `tests/vault.rs` |
| Harmful changes in libraries | Versions fixed in `Cargo.lock`; `cargo deny` on every change | `.github/workflows/ci.yml` |

By hand, before a release: search the memory of the running program for passwords, keys
and contents after locking; try to open it from another program of the same user; start it
in a folder full of fake libraries.

## Standards used

| Part | Standard |
|---|---|
| File and key encryption | AES-256-GCM, NIST FIPS 197 and SP 800-38D |
| Key derivation | HKDF-SHA256, RFC 5869 |
| Password function | Argon2id, RFC 9106 |
| Password rules | Follow NIST SP 800-63B: judged by strength, not by required characters; any Unicode, normalized; pasting allowed |
| Random numbers | The generator of Windows |
| Stored format | [Documented](docs/FORMAT.md), with an independent reader |

Droplock has not been reviewed by an outside security firm and has no certification, such as
FIPS 140-3 or Common Criteria. Argon2id is not a FIPS-approved function.

## Checking a download

Releases are not signed with a Windows certificate, so SmartScreen may warn about them.
Two ways to check one:

- Compare its SHA-256 with the one on the release page:
  `certutil -hashfile Droplock.exe SHA256`
- Ask GitHub which source it was built from:
  `gh attestation verify Droplock.exe --repo <owner>/droplock`

The build is reproducible: the same source and tools give the same file, byte for byte. See
[Building](README.md#building).
