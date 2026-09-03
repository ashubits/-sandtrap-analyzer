"""Read the #US (user strings) heap of a .NET assembly.

Ported from cape_parsers.utils.dotnet_utils.dotnet_user_strings
(CAPESandbox/CAPE-parsers, TLP:CLEAR). The #US heap holds every string
literal (`ldstr`) the compiler emitted, in IL emission order -- for a
malware family whose config is assigned via a handful of consecutive
`ldstr`/`stsfld` pairs in a static constructor, that order lines up with
the field order, which is what the positional lookups in redline.py and
asyncrat.py depend on. Needs dnfile (optional dependency); returns []
when it isn't installed rather than raising.
"""

import logging

try:
    import dnfile

    HAVE_DNFILE = True
    logging.getLogger("dnfile").setLevel(logging.CRITICAL)
    logging.getLogger("dnfile.stream").setLevel(logging.CRITICAL)
except ImportError:
    HAVE_DNFILE = False

log = logging.getLogger(__name__)


def dotnet_user_strings(data: bytes) -> list:
    if not HAVE_DNFILE:
        return []

    dn = None
    dn_strings = []
    try:
        dn = dnfile.dnPE(data=data)
        if not hasattr(dn, "net") or not hasattr(dn.net, "metadata"):
            return []

        us = dn.net.metadata.streams.get(b"#US", None)
        if not us:
            return []

        size = us.sizeof()
        offset = 1
        while offset < size:
            ret = us.get_with_size(offset)
            if not ret:
                break
            buf, readlen = ret
            try:
                if not buf.endswith(b"\x00\x00\x00"):
                    buf = buf[:-1]
                s = dnfile.stream.UserString(buf)
                if s.value:
                    dn_strings.append(s.value)
            except UnicodeDecodeError:
                pass
            offset += readlen
    except Exception as e:
        log.debug("dnfile error: %s", e)
        return []
    finally:
        if dn is not None:
            dn.close()

    return dn_strings
