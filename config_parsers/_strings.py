"""Printable ASCII/UTF-16LE string extraction, offset-ordered and de-duplicated.

Standalone re-implementation of cape_parsers.utils.strings.extract_strings
(CAPESandbox/CAPE-parsers), which builds the same result via a YARA rule.
yara-python ships no prebuilt Windows wheel for current Python versions, so
family parsers that only need "find printable strings" use this instead of
pulling in a from-source YARA build.
"""

import re

_MIN_DEFAULT = 5


def extract_strings(data: bytes, minchars: int = _MIN_DEFAULT) -> list:
    if not data:
        return []
    minchars = minchars or _MIN_DEFAULT

    ascii_re = re.compile(rb"[\x20-\x7e]{%d,}" % minchars)
    wide_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % minchars)

    instances = [(m.start(), m.end(), m.group()) for m in ascii_re.finditer(data)]
    instances += [(m.start(), m.end(), m.group()) for m in wide_re.finditer(data)]
    instances.sort(key=lambda t: t[0])

    strings = []
    last_end = -1
    for start, end, val in instances:
        if start < last_end:
            continue
        if b"\x00" in val:
            try:
                decoded = val.decode("utf-16le")
            except UnicodeDecodeError:
                continue
        else:
            decoded = val.decode("ascii", errors="ignore")
        if decoded:
            strings.append(decoded)
            last_end = end
    return strings
