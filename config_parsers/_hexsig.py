"""Minimal YARA hex-string -> compiled regex translator.

QakBot's own detection/extraction rule (embedded in analyzer.zip's
data/yara/QakBot.yar, "QakBot5") uses only three wildcard forms: `??`
(any byte), `N?` (nibble-fixed byte range) and `[n]` (n unknown bytes).
yara-python ships no prebuilt wheel for current Python/Windows combos, so
rather than pull in a from-source YARA build for three fixed signatures,
this covers just those forms -- it is not a general YARA hex-string parser.
"""

import re


def compile_hex_signature(sig: str):
    parts = []
    for tok in sig.split():
        if tok == "??":
            parts.append(b".")
        elif re.fullmatch(r"\[\d+\]", tok):
            parts.append(b"." * int(tok[1:-1]))
        elif re.fullmatch(r"[0-9A-Fa-f]\?", tok):
            hi = int(tok[0], 16)
            parts.append(b"[\\x%02x-\\x%02x]" % (hi << 4, (hi << 4) | 0xF))
        elif re.fullmatch(r"\?[0-9A-Fa-f]", tok):
            lo = int(tok[1], 16)
            options = b"|".join(b"\\x%02x" % ((hi << 4) | lo) for hi in range(16))
            parts.append(b"(?:" + options + b")")
        elif re.fullmatch(r"[0-9A-Fa-f]{2}", tok):
            parts.append(re.escape(bytes.fromhex(tok)))
        else:
            raise ValueError(f"unsupported hex-signature token: {tok!r}")
    return re.compile(b"".join(parts), re.DOTALL)
