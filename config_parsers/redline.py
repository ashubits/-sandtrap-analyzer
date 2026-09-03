"""RedLine Stealer config extractor.

Ported from cape_parsers.CAPE.core.RedLine (CAPESandbox/CAPE-parsers,
TLP:CLEAR; itself credited there to Gi7w0rm / kevthehermit's RATDecoders).
RedLine keeps its C2 host, a "botnet"/campaign id, and an XOR key as three
adjacent .NET user-string literals, anchored either around a fixed marker
string ("Yandex\\YaAddon", an artifact of a stealer module RedLine borrows
code from) or around the literal "Authorization" header name. Each is
double-base64 + repeating-XOR "encrypted" with the neighboring key string --
this is RedLine's own scheme, not a standard cipher. Falls back to matching
raw IL `ldstr`/`stsfld` byte patterns via dnfile when the heap-order lookup
above doesn't resolve a valid C2 (dnfile optional; skipped if absent).
"""

import base64
import re
from contextlib import suppress

from ._dotnet import dotnet_user_strings
from ._strings import extract_strings

FAMILY = "RedLine"

_PATTERNS = [
    re.compile(
        rb"(?x)\x02\x72(...)\x70\x7D...\x04\x02\x72(...)\x70\x7D...\x04"
        rb"\x02\x72(...)\x70\x7D...\x04\x02\x72(...)\x70\x7D...\x04",
        re.DOTALL,
    ),
    re.compile(
        rb"(?x)\x72(...)\x70\x0A\x72(...)\x70\x0B\x72(...)\x70\x0C\x72(...)\x70\x0D",
        re.DOTALL,
    ),
    re.compile(
        rb"(?x)\x02\x72(...)\x70\x7D...\x04\x02\x72(...)\x70\x7D...\x04",
        re.DOTALL,
    ),
    re.compile(
        rb"(?x)\x02\x28...\x0A\x02\x72(...)\x70\x7D...\x04\x02\x72(...)\x70\x7D...\x04",
        re.DOTALL,
    ),
    re.compile(
        rb"(?x)\x72(...)\x70\x80...\x04\x72(...)\x70\x80...\x04"
        rb"\x72(...)\x70\x80...\x04\x72(...)\x70\x80...\x04",
        re.DOTALL,
    ),
    re.compile(
        rb"(?x)\x72(...)\x70\x80...\x04\x72(...)\x70\x80...\x04",
        re.DOTALL,
    ),
]


def _decrypt(str_to_dec, key):
    first_dec = base64.b64decode(str_to_dec)
    expanded_key = key
    for i in range(len(first_dec)):
        expanded_key = expanded_key + str(expanded_key[i % len(key)])
    xored = "".join(chr(a ^ ord(b)) for a, b in zip(first_dec, expanded_key))
    third_dec = base64.b64decode(xored)
    return str(third_dec)[2:-1]


def extract_config(data: bytes):
    if data[:2] != b"MZ":
        return None

    user_strings = extract_strings(data=data)
    if not user_strings:
        user_strings = dotnet_user_strings(data=data)
    if not user_strings:
        return None

    key = c2 = botnet = None

    with suppress(Exception):
        base_location = user_strings.index("Yandex\\YaAddon")
        with suppress(Exception):
            key = user_strings[base_location - 1]
            c2 = _decrypt(user_strings[base_location - 3], key)
            if not c2 or "." not in c2:
                c2 = _decrypt(user_strings[base_location - 4], key)
                botnet = _decrypt(user_strings[base_location - 3], key)
            else:
                botnet = _decrypt(user_strings[base_location - 2], key)
        if not c2 or "." not in c2:
            with suppress(Exception):
                key = user_strings[base_location + 3]
                c2 = _decrypt(user_strings[base_location + 1], key)
                botnet = _decrypt(user_strings[base_location + 2], key)

    auth_field = None
    if (not c2 or "." not in c2) and "Authorization" in user_strings:
        with suppress(Exception):
            base_location = user_strings.index("Authorization")
            auth_field = user_strings[base_location - 1]
            delta = base_location
            while True:
                delta += 1
                if "==" in user_strings[delta]:
                    c2 = user_strings[delta]
                    if "=" in user_strings[delta + 1]:
                        botnet = user_strings[delta + 1]
                        key = user_strings[delta + 2]
                        if "=" in key:
                            key = user_strings[delta + 3]
                    else:
                        key = user_strings[delta + 1]
                    c2 = _decrypt(c2, key)
                    if botnet:
                        botnet = _decrypt(botnet, key)
                    break

    if (not c2 or "." not in c2):
        with suppress(Exception):
            import dnfile

            dn = dnfile.dnPE(data=data)
            for pattern in _PATTERNS:
                extracted = []
                for match in pattern.findall(data):
                    for item in match:
                        us = dn.net.user_strings.get(int.from_bytes(item, "little"))
                        if us and us.value:
                            extracted.append(us.value)
                if extracted:
                    if len(extracted) == 3:
                        key = extracted[2]
                        c2 = _decrypt(extracted[0], key)
                        botnet = _decrypt(extracted[1], key)
                        if "." in c2:
                            break
                    else:
                        c2 = extracted[0]
                        botnet = extracted[1]
            dn.close()

    if not c2 or "." not in c2:
        return None

    raw = {"botnet": botnet, "cryptokey": key}
    if auth_field:
        raw["Authorization"] = auth_field

    return {"c2": [c2], "raw": raw}


if __name__ == "__main__":
    import sys

    with open(sys.argv[1], "rb") as f:
        print(extract_config(f.read()))
