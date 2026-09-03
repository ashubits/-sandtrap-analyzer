"""Cobalt Strike Beacon config extractor (versions 3 and 4).

Ported from cape_parsers.CAPE.community.CobaltStrikeBeacon (CAPESandbox/
CAPE-parsers, TLP:CLEAR; originally by Gal Kristal / SentinelOne, based on
JPCERTCC's cobaltstrikescan.py). A Beacon's config is a fixed-layout table
of {param_number, type, length, value} records, byte-XORed with a single
constant (0x69 for v3, 0x2E for v4) and located by matching the XORed form
of that table's first few records against a known bit pattern. Falls back
to a second recovery path for configs stored AES/XOR-"encrypted" in the
.data section rather than plaintext-after-XOR, using the repeated-4-byte-key
heuristic from the original tool. Requires pefile (optional dependency).
"""

import re
from collections import OrderedDict
from socket import inet_ntoa
from struct import unpack

try:
    import pefile

    HAVE_PEFILE = True
except ImportError:
    HAVE_PEFILE = False

FAMILY = "CobaltStrikeBeacon"

SUPPORTED_VERSIONS = (3, 4)


class _confConsts:
    TYPE_NONE = 0
    TYPE_SHORT = 1
    TYPE_INT = 2
    TYPE_STR = 3

    START_PATTERNS = {
        3: b"\x69\x68\x69\x68\x69\x6b..\x69\x6b\x69\x68\x69\x6b..\x69\x6a",
        4: b"\x2e\x2f\x2e\x2f\x2e\x2c..\x2e\x2c\x2e\x2f\x2e\x2c..\x2e",
    }
    START_PATTERN_DECODED = b"\x00\x01\x00\x01\x00\x02..\x00\x02\x00\x01\x00\x02..\x00"
    CONFIG_SIZE = 4096
    XORBYTES = {3: 0x69, 4: 0x2E}


class _packedSetting:
    def __init__(self, pos, datatype, length=0, isBlob=False, isHeaders=False, isIpAddress=False,
                 isBool=False, isDate=False, boolFalseValue=0, isProcInjectTransform=False,
                 isMalleableStream=False, enum=None, mask=None):
        self.pos = pos
        self.datatype = datatype
        self.is_blob = isBlob
        self.is_headers = isHeaders
        self.is_ipaddress = isIpAddress
        self.is_bool = isBool
        self.is_date = isDate
        self.is_malleable_stream = isMalleableStream
        self.bool_false_value = boolFalseValue
        self.is_transform = isProcInjectTransform
        self.enum = enum
        self.mask = mask
        if datatype == _confConsts.TYPE_STR and length == 0:
            raise ValueError("if datatype is TYPE_STR then length must not be 0")
        if datatype == _confConsts.TYPE_SHORT:
            self.length = 2
        elif datatype == _confConsts.TYPE_INT:
            self.length = 4
        else:
            self.length = length

    def binary_repr(self):
        self_repr = bytearray(6)
        self_repr[1] = self.pos
        self_repr[3] = self.datatype
        self_repr[4:6] = self.length.to_bytes(2, "big")
        return self_repr

    def pretty_repr(self, full_config_data):
        data_offset = full_config_data.find(self.binary_repr())
        if data_offset < 0:
            return "Not Found"

        repr_len = len(self.binary_repr())
        conf_data = full_config_data[data_offset + repr_len: data_offset + repr_len + self.length]

        if self.datatype == _confConsts.TYPE_SHORT:
            val = unpack(">H", conf_data)[0]
            if self.is_bool:
                return str(val != self.bool_false_value)
            if self.enum:
                return self.enum.get(val)
            if self.mask:
                return [v for k, v in self.mask.items() if (k == 0 == val) or (k & val)]
            return val

        if self.datatype == _confConsts.TYPE_INT:
            if self.is_ipaddress:
                return inet_ntoa(conf_data)
            val = unpack(">I", conf_data)[0]
            if self.is_date and val != 0:
                s = str(val)
                return f"{s[:4]}-{s[4:6]}-{s[6:]}"
            return val

        if self.is_blob:
            if self.is_transform:
                if conf_data == bytes(len(conf_data)):
                    return "Empty"
                prepend_length = unpack(">I", conf_data[:4])[0]
                prepend = conf_data[4:4 + prepend_length].hex()
                append_length_offset = prepend_length + 4
                append_length = unpack(">I", conf_data[append_length_offset:append_length_offset + 4])[0]
                append = conf_data[append_length_offset + 4:append_length_offset + 4 + append_length].hex()
                return [prepend, append if append_length < 256 and append != bytes(append_length).hex() else "Empty"]
            return conf_data.hex()

        if self.is_headers:
            conf_data = conf_data.strip(b"\x00")
            return [chunk[1:].decode(errors="ignore") for chunk in conf_data.split(b"\x00") if len(chunk) > 1]

        return conf_data.strip(b"\x00").decode(errors="ignore")


class _BeaconSettings:
    BEACON_TYPE = {0x0: "HTTP", 0x1: "Hybrid HTTP DNS", 0x2: "SMB", 0x4: "TCP", 0x8: "HTTPS", 0x10: "Bind TCP"}
    ACCESS_TYPE = {0x1: "Use direct connection", 0x2: "Use IE settings", 0x4: "Use proxy server"}

    def __init__(self):
        self.settings = OrderedDict()
        s = self.settings
        s["BeaconType"] = _packedSetting(1, _confConsts.TYPE_SHORT, mask=self.BEACON_TYPE)
        s["Port"] = _packedSetting(2, _confConsts.TYPE_SHORT)
        s["SleepTime"] = _packedSetting(3, _confConsts.TYPE_INT)
        s["MaxGetSize"] = _packedSetting(4, _confConsts.TYPE_INT)
        s["Jitter"] = _packedSetting(5, _confConsts.TYPE_SHORT)
        s["MaxDNS"] = _packedSetting(6, _confConsts.TYPE_SHORT)
        s["C2Server"] = _packedSetting(8, _confConsts.TYPE_STR, 256)
        s["UserAgent"] = _packedSetting(9, _confConsts.TYPE_STR, 128)
        s["HttpPostUri"] = _packedSetting(10, _confConsts.TYPE_STR, 64)
        s["HttpGet_Metadata"] = _packedSetting(12, _confConsts.TYPE_STR, 256, isHeaders=True)
        s["HttpPost_Metadata"] = _packedSetting(13, _confConsts.TYPE_STR, 256, isHeaders=True)
        s["SpawnTo"] = _packedSetting(14, _confConsts.TYPE_STR, 16, isBlob=True)
        s["PipeName"] = _packedSetting(15, _confConsts.TYPE_STR, 128)
        s["DNS_Idle"] = _packedSetting(19, _confConsts.TYPE_INT, isIpAddress=True)
        s["DNS_Sleep"] = _packedSetting(20, _confConsts.TYPE_INT)
        s["SSH_Host"] = _packedSetting(21, _confConsts.TYPE_STR, 256)
        s["SSH_Port"] = _packedSetting(22, _confConsts.TYPE_SHORT)
        s["SSH_Username"] = _packedSetting(23, _confConsts.TYPE_STR, 128)
        s["HttpGet_Verb"] = _packedSetting(26, _confConsts.TYPE_STR, 16)
        s["HttpPost_Verb"] = _packedSetting(27, _confConsts.TYPE_STR, 16)
        s["HttpPostChunk"] = _packedSetting(28, _confConsts.TYPE_INT)
        s["Spawnto_x86"] = _packedSetting(29, _confConsts.TYPE_STR, 64)
        s["Spawnto_x64"] = _packedSetting(30, _confConsts.TYPE_STR, 64)
        s["CryptoScheme"] = _packedSetting(31, _confConsts.TYPE_SHORT)
        s["Proxy_Config"] = _packedSetting(32, _confConsts.TYPE_STR, 128)
        s["Proxy_User"] = _packedSetting(33, _confConsts.TYPE_STR, 64)
        s["Proxy_Behavior"] = _packedSetting(35, _confConsts.TYPE_SHORT, enum=self.ACCESS_TYPE)
        s["Watermark"] = _packedSetting(37, _confConsts.TYPE_INT)
        s["bStageCleanup"] = _packedSetting(38, _confConsts.TYPE_SHORT, isBool=True)
        s["KillDate"] = _packedSetting(40, _confConsts.TYPE_INT, isDate=True)
        s["bProcInject_StartRWX"] = _packedSetting(43, _confConsts.TYPE_SHORT, isBool=True, boolFalseValue=4)
        s["bProcInject_UseRWX"] = _packedSetting(44, _confConsts.TYPE_SHORT, isBool=True, boolFalseValue=32)
        s["bUsesCookies"] = _packedSetting(50, _confConsts.TYPE_SHORT, isBool=True)
        s["HostHeader"] = _packedSetting(54, _confConsts.TYPE_STR, 128)


def _decode_config(cfg_blob, version):
    return bytes(b ^ _confConsts.XORBYTES[version] for b in cfg_blob)


def _parse_config(data, version):
    comp_pattern = re.compile(_confConsts.START_PATTERNS[version], re.DOTALL)
    re_start_match = comp_pattern.search(data)
    comp_pattern_decoded = re.compile(_confConsts.START_PATTERN_DECODED, re.DOTALL)
    re_start_decoded_match = comp_pattern_decoded.search(data)

    if not re_start_match and not re_start_decoded_match:
        return None

    encoded_offset = re_start_match.start() if re_start_match else -1
    decoded_offset = re_start_decoded_match.start() if re_start_decoded_match else -1

    if encoded_offset >= 0:
        full_config_data = _decode_config(data[encoded_offset:encoded_offset + _confConsts.CONFIG_SIZE], version)
    else:
        full_config_data = data[decoded_offset:decoded_offset + _confConsts.CONFIG_SIZE]

    parsed = {}
    for name, packed in _BeaconSettings().settings.items():
        val = packed.pretty_repr(full_config_data)
        if val != "Not Found":
            parsed[name] = val
    return parsed or None


def _parse_encrypted_config(data, version=None):
    if not HAVE_PEFILE:
        return None
    THRESHOLD = 1100
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError:
        return None
    data_sections = [s for s in pe.sections if s.Name.find(b".data") != -1]
    if not data_sections:
        return None
    sect_data = data_sections[0].get_data()

    offset = 0
    key = None
    size = 0
    while offset < len(sect_data):
        candidate = sect_data[offset:offset + 4]
        if candidate != bytes(4) and sect_data.count(candidate) >= THRESHOLD:
            key = candidate
            size = int.from_bytes(sect_data[offset - 4:offset], "little")
            encrypted_offset = offset + 16 - (offset % 16)
            break
        offset += 4

    if not key or size <= 0 or size > len(sect_data):
        return None

    enc_data = sect_data[encrypted_offset:encrypted_offset + size]
    dec_data = bytes(c ^ key[i % 4] for i, c in enumerate(enc_data))

    for ver in ([version] if version else SUPPORTED_VERSIONS):
        parsed = _parse_config(dec_data, ver)
        if parsed:
            return parsed
    return None


def extract_config(data: bytes):
    if not HAVE_PEFILE:
        return None
    if data[:2] != b"MZ":
        return None

    parsed = None
    for version in SUPPORTED_VERSIONS:
        parsed = _parse_config(data, version)
        if parsed:
            break
    if not parsed:
        parsed = _parse_encrypted_config(data)
    if not parsed:
        return None

    c2 = []
    if "C2Server" in parsed and isinstance(parsed["C2Server"], str) and "," in parsed["C2Server"]:
        host, get_path = parsed["C2Server"].split(",", 1)
        port = parsed.get("Port", 80)
        c2.append(f"{host}:{port}{get_path}")

    return {"c2": c2, "raw": parsed}


if __name__ == "__main__":
    import sys

    with open(sys.argv[1], "rb") as f:
        print(extract_config(f.read()))
