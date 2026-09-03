"""AsyncRAT / DcRat config extractor.

AsyncRAT stores its settings as static fields in a `Settings` class,
assigned via literal `ldstr` string operands in the .NET binary. Every
field except the plaintext "Key" and "MTX"/mutex strings is base64(iv[16] +
AES-256-CBC(value)), with the AES key derived from the plaintext Key field
via PBKDF2-HMAC-SHA1(Key, SALT, 50000 iterations, 32 bytes) -- SALT is a
fixed 16-byte constant hardcoded into every unmodified AsyncRAT/DcRat build
(`Client.Algorithm.Aes256`), documented consistently across public writeups
(Fortinet, SentinelOne, Securityinbits, embee-research).

Unlike the other four parsers in this package, there is no maintained
reference implementation of this in CAPE-parsers to port -- current CAPEv2
delegates AsyncRAT to the third-party `rat_king_parser` package, which
needs a full .NET IL disassembler (dnlib via pythonnet) SandTrap doesn't
carry. Without disassembling IL to bind each ldstr to its target field by
name, this can't know which string is "Hosts" vs "Ports" vs "Key" by
position alone -- so instead it brute-forces: every .NET user-string is
tried as a candidate decryption key against every base64-shaped user-string
as candidate ciphertext, and a hit is kept only when AES-CBC decryption
+ PKCS7 unpad succeeds AND the plaintext is mostly printable. This is
correctness-by-construction (a wrong key/ciphertext pairing essentially
never unpads cleanly by chance), not a positional guess, but the family
label attached to the fields (host/port/mutex) below is still heuristic.
Requires dnfile and pycryptodomex (both optional dependencies).
"""

import re
from contextlib import suppress

from ._dotnet import dotnet_user_strings

try:
    from Cryptodome.Cipher import AES
    from Cryptodome.Hash import SHA1
    from Cryptodome.Protocol.KDF import PBKDF2
    from Cryptodome.Util.Padding import unpad

    HAVE_CRYPTODOME = True
except ImportError:
    HAVE_CRYPTODOME = False

FAMILY = "AsyncRAT"

_SALT = bytes.fromhex("BFEB1E56FBCD97FBBFEB1E56FBCD97FB")
_ITERATIONS = 50000

_B64_RE = re.compile(r"^[A-Za-z0-9+/]{24,}={0,2}$")
_KEY_CANDIDATE_RE = re.compile(r"^[A-Za-z0-9]{20,64}$")
_MUTEX_RE = re.compile(r"(AsyncMutex|DcRatMutex|Venom RAT|Venom_RAT|Xar_Mutex)", re.IGNORECASE)

_MAX_KEY_CANDIDATES = 200


def _derive_key(password: str) -> bytes:
    return PBKDF2(password.encode(), _SALT, dkLen=32, count=_ITERATIONS, hmac_hash_module=SHA1)


def _try_decrypt(aes_key: bytes, b64_value: str):
    import base64

    with suppress(Exception):
        raw = base64.b64decode(b64_value, validate=True)
        if len(raw) <= 16 or (len(raw) - 16) % 16 != 0:
            return None
        iv, ct = raw[:16], raw[16:]
        cipher = AES.new(aes_key, AES.MODE_CBC, iv)
        plain = unpad(cipher.decrypt(ct), AES.block_size)
        text = plain.decode("utf-8")
        printable = sum(1 for c in text if c.isprintable())
        if text and printable / len(text) > 0.9:
            return text
    return None


def extract_config(data: bytes):
    if not HAVE_CRYPTODOME:
        return None
    if data[:2] != b"MZ":
        return None

    strings = dotnet_user_strings(data)
    if not strings:
        return None

    ciphertext_candidates = [s for s in dict.fromkeys(strings) if _B64_RE.match(s)]
    key_candidates = [s for s in dict.fromkeys(strings) if _KEY_CANDIDATE_RE.match(s)][:_MAX_KEY_CANDIDATES]
    if not ciphertext_candidates or not key_candidates:
        return None

    winning_key = None
    winning_key_str = None
    for key_str in key_candidates:
        aes_key = _derive_key(key_str)
        hits = 0
        for ct in ciphertext_candidates:
            if _try_decrypt(aes_key, ct) is not None:
                hits += 1
                if hits >= 2:
                    break
        if hits >= 2:
            winning_key = aes_key
            winning_key_str = key_str
            break

    if winning_key is None:
        return None

    decoded = {}
    for ct in ciphertext_candidates:
        plain = _try_decrypt(winning_key, ct)
        if plain is not None:
            decoded[ct] = plain

    mutex = next((s for s in strings if _MUTEX_RE.search(s)), None)

    hosts = ports = None
    for plain in decoded.values():
        parts = [p for p in plain.split(",") if p]
        if not parts:
            continue
        if all(p.isdigit() and len(p) <= 5 for p in parts):
            ports = parts
        elif all(re.match(r"^[\w.\-]+$", p) for p in parts) and any("." in p for p in parts):
            hosts = parts

    c2 = []
    if hosts and ports:
        for i, host in enumerate(hosts):
            port = ports[i] if i < len(ports) else ports[-1]
            c2.append(f"{host}:{port}")
    elif hosts:
        c2 = list(hosts)

    raw = {"Key": winning_key_str, "decoded_fields": list(decoded.values())}
    if mutex:
        raw["Mutex"] = mutex
    if hosts:
        raw["Hosts"] = hosts
    if ports:
        raw["Ports"] = ports

    if not c2 and not mutex:
        return None

    return {"c2": c2, "raw": raw}


if __name__ == "__main__":
    import sys

    with open(sys.argv[1], "rb") as f:
        print(extract_config(f.read()))
