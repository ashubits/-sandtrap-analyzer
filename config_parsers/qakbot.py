"""QakBot config extractor.

Ported from cape_parsers.CAPE.core.QakBot (CAPESandbox/CAPE-parsers,
TLP:CLEAR). Modern QakBot (the "QakBot5" build) stores its C2 list and
campaign config as two AES-256-CBC-encrypted blobs inside the core DLL; the
AES key/IV material is itself recovered by locating three fixed instruction
sequences (see _hexsig.py) via a hardcoded PE offset walk (the same
literal `pe.get_dword_from_offset`/`get_rva_from_offset` chain the upstream
CAPE parser uses -- there is no public documentation of this layout beyond
the reference implementation) and decrypting an embedded string table with
it. Requires pefile and pycryptodomex (both optional dependencies); returns
None immediately if either is missing.
"""

import datetime
import hashlib
import ipaddress
import socket
import struct
from contextlib import suppress

from ._hexsig import compile_hex_signature

try:
    import pefile

    HAVE_PEFILE = True
except ImportError:
    HAVE_PEFILE = False

try:
    from Cryptodome.Cipher import AES, ARC4
    from Cryptodome.Util.Padding import unpad

    HAVE_CRYPTODOME = True
except ImportError:
    HAVE_CRYPTODOME = False

FAMILY = "QakBot"

_SIG_C2LIST = compile_hex_signature(
    "0F B7 1D [4] B? [2] 00 00 E8 [4] 8B D3 4? 89 45 ?? 4? 33 C9 4? 8D 0D [4] 4? 8B C0 4? 8B F8 E8"
)
_SIG_CAMPAIGN = compile_hex_signature(
    "0F B7 1D [4] B? [2] 00 00 E8 [4] 8B D3 4? 89 44 24 ?? 4? 33 C9 4? 8D 0D [4] 4? 8B C0 4? 8B F8 E8"
)
_SIG_DECRYPT_STR = compile_hex_signature(
    "89 4C 24 ?? 4? 8D 05 [3] 00 C7 44 24 [5] 4? 8D 0D [3] 00 4? B? [4] 4? 89 44 24 ?? 4? 8D 05 [3] 00 B? [4] E8 [3] 00 4? 83 C4"
)

_CONFIG_MAP = {
    b"2": "Install timestamp",
    b"3": "Exe timestamp",
    b"7": "CC main interval current",
    b"10": "Bot group",
    b"11": "Install type",
    b"14": "Cron cache",
    b"39": "External IP",
    b"40": "Worm disabled",
    b"45": "Current CC server",
    b"46": "Current CC port",
    b"48": "CC main start delay",
    b"49": "Sysinfo sent OK",
    b"54": "Stager 1 path",
    b"55": "Bot start timestamp",
    b"58": "Stager 1 PID",
}


def _parse_config(data):
    config = {}
    for entry in filter(None, data.split(b"\r\n")):
        with suppress(Exception):
            k, v = entry.rsplit(b"=", 1)
            if k == b"3":
                config[_CONFIG_MAP.get(k, k.decode())] = datetime.datetime.fromtimestamp(int(v)).strftime(
                    "%H:%M:%S %d-%m-%Y"
                )
            else:
                config[_CONFIG_MAP.get(k, k.decode())] = v.decode(errors="ignore")
    return config


def _get_ips(data):
    addrs = []
    for segment in data.split(b"\x00"):
        with suppress(Exception):
            _, ip_int, port = struct.unpack("!BIH", segment)
            addrs.append(f"{ipaddress.ip_address(ip_int)}:{port}")
    return addrs


def _decrypt_aes_cbc(encrypted_data, key, iv):
    with suppress(Exception):
        cipher = AES.new(key, AES.MODE_CBC, iv)
        return unpad(cipher.decrypt(encrypted_data), AES.block_size)
    return b""


def _decrypt_strings(data, xor_key):
    decoded_strings = []
    current = bytearray()
    key_index = 0
    num = 0
    key_len = len(xor_key)
    for byte in data:
        decoded_byte = byte ^ xor_key[key_index] & 0xFF
        if decoded_byte != 0:
            current.append(decoded_byte)
        else:
            with suppress(Exception):
                dec_str = current.decode("utf-8")
                decoded_strings.append(f"{num - len(dec_str)}|{dec_str}")
                current.clear()
        key_index = (key_index + 1) % key_len
        num += 1
    return decoded_strings


def extract_config(data: bytes):
    if not (HAVE_PEFILE and HAVE_CRYPTODOME):
        return None
    if data[:2] != b"MZ":
        return None

    end_config = {}
    with suppress(Exception):
        pe = pefile.PE(data=data, fast_load=False)

        c2decrypt = next((m.start() for m in _SIG_C2LIST.finditer(data)), None)
        confdecrypt = next((m.start() for m in _SIG_CAMPAIGN.finditer(data)), None)
        decrypt_offset = next((m.start() for m in _SIG_DECRYPT_STR.finditer(data)), None)

        if not (decrypt_offset is not None and c2decrypt is not None and confdecrypt is not None):
            return None

        aes_pwd_disp = pe.get_dword_from_offset(decrypt_offset + 7)
        aes_pwd_rva = pe.get_rva_from_offset(decrypt_offset + 11) + aes_pwd_disp
        aes_pwd_size = pe.get_dword_from_offset(decrypt_offset + 15)
        aes_pwd = pe.get_data(aes_pwd_rva, aes_pwd_size)
        key = hashlib.sha256(aes_pwd).digest()

        enc_xor_disp = pe.get_dword_from_offset(decrypt_offset + 40)
        enc_xor_rva = pe.get_rva_from_offset(decrypt_offset + 44) + enc_xor_disp
        enc_xor_size = pe.get_dword_from_offset(decrypt_offset + 28)
        enc_xor = pe.get_data(enc_xor_rva, enc_xor_size)

        enc_strs_disp = pe.get_dword_from_offset(decrypt_offset + 22)
        enc_strs_rva = pe.get_rva_from_offset(decrypt_offset + 26) + enc_strs_disp
        enc_strs_size = pe.get_dword_from_offset(decrypt_offset + 45)
        enc_strs = pe.get_data(enc_strs_rva, enc_strs_size)

        xor_key = _decrypt_aes_cbc(enc_xor[16:], key, enc_xor[:16])
        decoded = _decrypt_strings(enc_strs, xor_key)
        if not decoded:
            return None

        c2blob_disp = pe.get_dword_from_offset(c2decrypt + 29)
        c2blob_rva = pe.get_rva_from_offset(c2decrypt + 33) + c2blob_disp
        c2blob_size_disp = pe.get_dword_from_offset(c2decrypt + 3)
        c2blob_size_rva = pe.get_rva_from_offset(c2decrypt + 7) + c2blob_size_disp
        c2blob_size = pe.get_word_at_rva(c2blob_size_rva)
        c2blob = pe.get_data(c2blob_rva, c2blob_size)
        c2blob_pwd_index = str(pe.get_dword_from_offset(c2decrypt + 8))

        confblob_disp = pe.get_dword_from_offset(confdecrypt + 30)
        confblob_rva = pe.get_rva_from_offset(confdecrypt + 34) + confblob_disp
        confblob_size_disp = pe.get_dword_from_offset(confdecrypt + 3)
        confblob_size_rva = pe.get_rva_from_offset(confdecrypt + 7) + confblob_size_disp
        confblob_size = pe.get_word_at_rva(confblob_size_rva)
        confblob = pe.get_data(confblob_rva, confblob_size)

        for val in decoded:
            index, aes_pwd_str = val.split("|", 1)
            if index != c2blob_pwd_index:
                continue
            key = hashlib.sha256(aes_pwd_str.encode("utf-8")).digest()

            c2_plain = _decrypt_aes_cbc(c2blob[17:], key, c2blob[1:17])
            if c2_plain:
                ip_list = _get_ips(c2_plain[32:])
                if ip_list:
                    end_config["C2s"] = ip_list

            conf_plain = _decrypt_aes_cbc(confblob[17:], key, confblob[1:17])
            if conf_plain:
                end_config.update(_parse_config(conf_plain[32:]))
            break

    if not end_config:
        return None

    c2 = [f"http://{c2}" for c2 in end_config.get("C2s", [])]
    return {"c2": c2, "raw": end_config}


if __name__ == "__main__":
    import sys

    with open(sys.argv[1], "rb") as f:
        print(extract_config(f.read()))
