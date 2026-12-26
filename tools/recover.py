"""Gets files out of a folder that Droplock has locked, without Droplock.

An independent implementation of docs/FORMAT.md. It shows that the format is
what the document says, and that nobody depends on Droplock to reach their files.

    pip install cryptography argon2-cffi
    python recover.py <locked folder> <new empty folder>

Asks for the password or the recovery key. It never changes the locked folder.
"""

import getpass
import json
import pathlib
import struct
import sys
import unicodedata

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CHUNK = 64 * 1024
SEALED = CHUNK + 28
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def unseal(key, sealed, aad):
    return AESGCM(key).decrypt(sealed[:12], sealed[12:], aad)


def derive(key, purpose, context=b""):
    info = b"droplock/v1/" + purpose + b"/" + context
    return HKDF(hashes.SHA256(), 32, None, info).derive(key)


def master_key(header, secret):
    """Unwraps the master key with a password or a recovery key."""
    vault = header["id"]
    code = secret.upper().replace("-", "").replace(" ", "").translate(str.maketrans("OIL", "011"))
    if header["recovery_slot"] and len(code) == 32 and all(c in ALPHABET for c in code):
        number = 0
        for c in code:
            number = number << 5 | ALPHABET.index(c)
        wrapping = derive(number.to_bytes(20, "big") + bytes(12), b"recovery", vault.encode())
        try:
            return unseal(wrapping, bytes.fromhex(header["recovery_slot"]), f"droplock/v1/recovery/{vault}".encode())
        except InvalidTag:
            pass  # It may still be a password that looks like a key.
    kdf, salt = header["kdf"], header["salt"]
    m, t, p = kdf["memory_kib"], kdf["passes"], kdf["lanes"]
    password = unicodedata.normalize("NFC", secret).encode()
    wrapping = hash_secret_raw(password, bytes.fromhex(salt), t, m, p, 32, Type.ID)
    return unseal(wrapping, bytes.fromhex(header["password_slot"]), f"droplock/v1/password/{vault}/{m}/{t}/{p}/{salt}".encode())


class Reader:
    """Reads the fields of the index, which are stored in postcard format."""

    def __init__(self, data):
        self.data, self.at = data, 0

    def bytes(self, count):
        part = self.data[self.at : self.at + count]
        if len(part) != count:
            raise ValueError("the index ends too early")
        self.at += count
        return part

    def number(self):
        value = shift = 0
        while True:
            byte = self.bytes(1)[0]
            value |= (byte & 0x7F) << shift
            shift += 7
            if byte < 0x80:
                return value

    def text(self):
        return self.bytes(self.number()).decode()


def read_index(plain):
    """Returns {number: (name, parent, file)}, where file is None for a directory."""
    r = Reader(plain)
    r.number()  # The next free number.
    nodes = {}
    for _ in range(r.number()):
        number, name, parent = r.number(), r.text(), r.number()
        r.number(), r.number(), r.number()  # Attributes, time of creation and of the last change.
        if r.number() == 0:
            for _ in range(r.number()):
                r.text(), r.number()  # The children, which name their parent themselves.
            nodes[number] = (name, parent, None)
        else:
            blob, size, valid = r.bytes(16), r.number(), r.number()
            streams = [(r.text(), r.bytes(r.number())) for _ in range(r.number())]
            nodes[number] = (name, parent, (blob, size, valid, streams))
    return nodes


def path_of(nodes, number):
    parts = []
    while number != 0:
        name, number, _ = nodes[number]
        # The folder may have been made by someone who wants to do harm.
        if name in ("", ".", "..") or any(c < " " or c in '\\/:*?"<>|' for c in name) or len(parts) > 1000:
            raise ValueError(f"unsafe name in the index: {name!r}")
        parts.append(name)
    return pathlib.Path(*reversed(parts))


def write_file(vault, master, file, target):
    blob, size, valid, _ = file
    with open(target, "xb") as out:
        if valid:
            key, name = derive(master, b"file", blob), blob.hex()
            with open(vault / "data" / name[:2] / name, "rb") as stored:
                for index in range((valid + CHUNK - 1) // CHUNK):
                    plain = unseal(key, stored.read(SEALED), blob + struct.pack("<Q", index))
                    wanted = min(CHUNK, valid - index * CHUNK)
                    if len(plain) < wanted:
                        raise ValueError("the encrypted data is too short")
                    out.write(plain[:wanted])
        out.truncate(size)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    vault, target = pathlib.Path(sys.argv[1]) / ".droplock", pathlib.Path(sys.argv[2])
    header = json.loads((vault / "vault.json").read_text("utf-8"))
    secret = getpass.getpass("Password or recovery key: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\r\n")
    try:
        master = master_key(header, secret)
    except InvalidTag:
        sys.exit("That is not the password or the recovery key of this folder.")

    sealed = (vault / "index").read_bytes()
    if sealed.startswith(b"DLIX\x02"):
        plain = unseal(derive(master, b"index2"), sealed[5:], header["id"].encode())
        length = struct.unpack("<Q", plain[8:16])[0]
        plain = plain[16 : 16 + length]
    elif sealed.startswith(b"DLIX\x01"):
        plain = unseal(derive(master, b"index"), sealed[5:], header["id"].encode())
    else:
        sys.exit("The index is damaged or has a newer format.")

    nodes = read_index(plain)
    target.mkdir(parents=True, exist_ok=True)
    if any(target.iterdir()):
        sys.exit("The target folder must be empty.")
    good = bad = 0
    for number, (_, _, file) in sorted(nodes.items()):
        if number == 0:
            continue
        path = path_of(nodes, number)
        full = target / path
        if file is None:
            full.mkdir(parents=True, exist_ok=True)
            continue
        full.parent.mkdir(parents=True, exist_ok=True)
        try:
            write_file(vault, master, file, full)
            good += 1
        except (InvalidTag, OSError, ValueError) as e:
            full.unlink(missing_ok=True)
            print(f"DAMAGED {path}: {e or type(e).__name__}")
            bad += 1
    print(f"{good} files recovered, {bad} damaged")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
