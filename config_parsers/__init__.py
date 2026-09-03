"""Malware family config-parsing.

Each sibling module (agenttesla, redline, cobaltstrike, qakbot, asyncrat)
exposes FAMILY and extract_config(data: bytes) -> dict | None, ported/adapted
from CAPEv2's own community config parsers (see each module's docstring for
its specific source and any deviations). extract_configs() below is
SandTrap's own dispatcher, run server-side in detonator.py against the
sample plus whatever CAPE/dropped-file dumps a detonation produced --
CAPEv2 normally runs this dispatch driven by YARA `cape_type` rule matches,
but this project doesn't carry a working yara-python build (see
config_parsers/_hexsig.py), so instead every family parser is simply tried
against every candidate blob. Each parser guards its own body and returns
None on any internal error or missing optional dependency, so a failure in
one family/blob never affects another.
"""

from . import agenttesla, asyncrat, cobaltstrike, qakbot, redline

_PARSERS = (agenttesla, redline, cobaltstrike, qakbot, asyncrat)

# Keep this bounded -- config parsing involves PE/dotnet parsing and, for
# QakBot/AsyncRAT, PBKDF2/AES work; running it against a multi-hundred-MB
# blob (a full memory dump, say) would stall report generation for little
# benefit, since real malware payloads/configs are almost always small.
_MAX_CANDIDATE_SIZE = 64 * 1024 * 1024


def extract_configs(candidates):
    """candidates: iterable of (source_label, data: bytes).

    Returns a list of {"family", "source", "config"} dicts, config being
    each parser's own {"c2": [...], "raw": {...}} result.
    """
    results = []
    seen = set()
    for label, data in candidates:
        if not data or len(data) > _MAX_CANDIDATE_SIZE:
            continue
        digest = hash(data)
        if digest in seen:
            continue
        seen.add(digest)

        for mod in _PARSERS:
            try:
                cfg = mod.extract_config(data)
            except Exception:
                cfg = None
            if cfg:
                results.append({"family": mod.FAMILY, "source": label, "config": cfg})
    return results
