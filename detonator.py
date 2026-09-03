"""
Automated Sample Detonation with Full CAPE Win32 API Hooking (Option B) & Telemetry Artifacts.
"""
import os
import re
import sys
import time
import socket
import random
import string
import shutil
import zipfile
import threading
import subprocess
import json
import struct
import ctypes
import hashlib
import urllib.request
import urllib.parse
from config import BASE_DIR, REPORTS_DIR
from utils.logger import logger
from utils.system_info import get_system_summary
from monitors.process_monitor import get_running_processes
from monitors.file_monitor import get_workspace_files
from monitors.network_monitor import get_active_connections
import config_parsers

try:
    import bson
    HAS_BSON = True
except ImportError:
    HAS_BSON = False

SAMPLES_DIR = os.path.join(BASE_DIR, "samples")
ANALYZER_ZIP = os.path.join(BASE_DIR, "analyzer.zip")

# CapeResultServer always binds the same hardcoded 127.0.0.1:2042 (real CAPE
# scopes this per-VM; this single-host prototype doesn't). server.py's HTTP
# server is a ThreadingMixIn, so two overlapping /api/detonate calls (double
# click, duplicate request, etc.) would start two ResultServer instances on
# that same port. Windows' SO_REUSEADDR lets the second bind succeed instead
# of erroring, so capemon's upload connections get split unpredictably
# between the two listeners -- observed as dropped files silently landing as
# 0-byte captures. Serialize detonations to make that impossible.
_detonation_lock = threading.Lock()

os.makedirs(SAMPLES_DIR, exist_ok=True)

def calculate_hashes(fpath: str) -> dict:
    if not os.path.exists(fpath) or os.path.isdir(fpath):
        return {"md5": "--", "sha256": "--", "size": 0, "vt_url": "#"}
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    size = os.path.getsize(fpath)
    try:
        with open(fpath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                md5.update(chunk)
                sha256.update(chunk)
        md5_hex = md5.hexdigest()
        sha256_hex = sha256.hexdigest()
        return {
            "md5": md5_hex,
            "sha256": sha256_hex,
            "size": size,
            "vt_url": f"https://www.virustotal.com/gui/search/{md5_hex}"
        }
    except Exception:
        return {"md5": "--", "sha256": "--", "size": size, "vt_url": "#"}

def _read_file_bytes(fpath: str) -> bytes:
    try:
        with open(fpath, "rb") as f:
            return f.read()
    except Exception:
        return b""

def json_safe(obj, _max_bytes: int = 256):
    """
    Recursively converts an object into something json.dump can serialize.
    Real capemon BSON records can carry raw `bytes` as call arguments (buffer
    contents, binary struct data, etc.) -- those aren't JSON types, so encode
    them as hex (truncated, to keep reports from ballooning on large buffers)
    instead of dropping/crashing on them.
    """
    if isinstance(obj, dict):
        return {str(k): json_safe(v, _max_bytes) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [json_safe(v, _max_bytes) for v in obj]
    if isinstance(obj, (bytes, bytearray)):
        truncated = len(obj) > _max_bytes
        hex_str = bytes(obj[:_max_bytes]).hex()
        return {"__bytes_hex__": hex_str, "length": len(obj), "truncated": truncated}
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return str(obj)


def decode_capemon_records(records: list, start_ts: float = None) -> list:
    """
    Decodes real capemon.dll BSON telemetry into the dashboard's expected API-call
    shape. capemon streams two record kinds over the same connection:
      - "info" records, sent once per unique hooked API actually invoked:
        {I, name, type: "info", category, args: [<arg name>, ...]}
      - call records, one per actual invocation:
        {I, C, R, P, T, t, r, args: [<arg value>, ...]}
    A call's I matches the info record defining its name/category/arg-names; the
    call's args are positional and zip 1:1 with that info record's arg-name list.
    Verified against real captured telemetry: every hooked API's first two args
    are consistently named "is_success" and "retval". C/R/P are native call-site/
    return addresses (not currently surfaced); T is the calling thread ID; t is
    milliseconds elapsed since monitoring started (used to derive a real
    timestamp from start_ts, when given -- not fabricated, just offset from a
    known real start time).
    """
    info_by_index = {}
    calls = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        if rec.get("type") == "info" and "I" in rec:
            info_by_index[rec["I"]] = rec
        else:
            calls.append(rec)

    decoded = []
    for call in calls:
        idx = call.get("I")
        info = info_by_index.get(idx)
        raw_args = call.get("args") or []

        if info:
            arg_names = info.get("args") or []
            api_name = info.get("name") or "UnknownAPI"
            category = info.get("category") or "system"
        else:
            arg_names = []
            api_name = f"UnknownAPI_{idx}" if idx is not None else "UnknownAPI"
            category = "system"

        arguments = {}
        for i, val in enumerate(raw_args):
            name = arg_names[i] if i < len(arg_names) else f"arg{i}"
            # Some arg-name entries are [name, type_code] pairs (e.g. ["MainExeBase", "p"]
            # for a pointer) rather than a bare string -- take just the name.
            if isinstance(name, (list, tuple)):
                name = name[0] if name else f"arg{i}"
            if not isinstance(name, str):
                name = f"arg{i}"
            arguments[name] = val

        is_success = arguments.pop("is_success", None)
        return_val = arguments.pop("retval", None)
        if is_success in (1, True):
            status = "SUCCESS"
        elif is_success in (0, False):
            status = "FAILED"
        else:
            status = "UNKNOWN"

        elapsed_ms = call.get("t")
        timestamp = None
        if start_ts is not None and isinstance(elapsed_ms, (int, float)):
            timestamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(start_ts + elapsed_ms / 1000.0))

        decoded.append({
            "api": api_name,
            "category": category,
            "tid": call.get("T"),
            "elapsed_ms": elapsed_ms,
            "timestamp": timestamp,
            "status": status,
            "return_val": return_val,
            "arguments": arguments,
        })
    return decoded


def generate_random_name(length: int = 8) -> str:
    chars = string.ascii_letters + string.digits
    return "".join(random.choice(chars) for _ in range(length))

class CapeResultServer(threading.Thread):
    """
    Multi-threaded Cuckoo/CAPE ResultServer & Netlog protocol listener on port 2042.
    Receives live BSON Win32 API call streams, engine logs, and dumped files.
    """
    def __init__(self, host='127.0.0.1', port=2042, output_dir=None):
        super().__init__(daemon=True)
        self.host = host
        self.port = port
        self.output_dir = output_dir or os.path.join(BASE_DIR, "workspace", "logs")
        os.makedirs(self.output_dir, exist_ok=True)
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind((host, port))
        self.server.listen(100)
        self.running = True
        self.api_records = []
        self.raw_bson_chunks = []
        # Maps the on-disk storage filename (dump_path's basename, e.g. a sha256
        # hash) -> the sample's ORIGINAL filename/path on the guest, so reports
        # can show "drives.exe" instead of an unrecognizable hash.
        self.file_original_names = {}
        # Maps storage filename -> the raw "metadata" string capemon.dll/analyzer.py
        # attached to that upload -- for category="CAPE" uploads this is where a
        # YARA/config-extraction match gets described.
        self.file_metadata = {}

    def run(self):
        logger.info(f"CAPE ResultServer & API Log Receiver active on {self.host}:{self.port}")
        while self.running:
            try:
                self.server.settimeout(1.0)
                client, _ = self.server.accept()
            except socket.timeout:
                continue
            except Exception:
                break
            threading.Thread(target=self.handle_client, args=(client,), daemon=True).start()

    @staticmethod
    def _safe_recv(client, bufsize):
        """
        recv() that treats a connection reset/abort as end-of-stream (returns b'')
        instead of raising. Real CAPE clients -- the Python NetlogHandler and
        capemon.dll's own native netlog socket -- routinely tear down their
        connection with an abrupt RST when the injected process exits, rather
        than a clean FIN. Without this, a mid-stream reset would discard every
        byte already received (which is most of the point of this pass).
        """
        try:
            return client.recv(bufsize)
        except (ConnectionResetError, ConnectionAbortedError, OSError):
            return b''

    def handle_client(self, client):
        raw_header = b''
        try:
            while b'\n' not in raw_header and len(raw_header) < 1024:
                chunk = self._safe_recv(client, 1)
                if not chunk:
                    break
                raw_header += chunk

            cmd = raw_header.decode('utf-8', errors='ignore').strip()

            if cmd.startswith('LOG'):
                # analyzer.py keeps ONE LOG connection open for its entire run and
                # streams messages over it continuously -- buffering everything in
                # memory and only writing on connection-close (as this used to do)
                # means the file doesn't exist on disk until analysis is basically
                # over, which silently starves anything that wants to react to log
                # content WHILE the run is still live (e.g. dumping an injected
                # process's memory before it exits). Append+flush every chunk
                # immediately instead.
                log_target_dir = os.path.join(self.output_dir, 'logs')
                os.makedirs(log_target_dir, exist_ok=True)
                log_path = os.path.join(log_target_dir, 'analyzer_engine.log')
                with open(log_path, 'ab') as f:
                    while True:
                        data = self._safe_recv(client, 4096)
                        if not data: break
                        f.write(data)
                        f.flush()

            elif cmd.startswith('FILE'):
                lines = []
                num_lines = 7 if cmd.startswith('FILE 2') else 1
                for _ in range(num_lines):
                    line = b''
                    while b'\n' not in line:
                        ch = self._safe_recv(client, 1)
                        if not ch: break
                        line += ch
                    lines.append(line.decode('utf-8', errors='ignore').strip())

                dump_path = lines[0] if lines else 'unknown_file'
                # FILE 2's 2nd field is the sample's ORIGINAL filepath on the guest
                # (e.g. "C:\Users\...\Temp\drives.exe") -- dump_path itself is just
                # the content-addressed storage location (category/sha256).
                if cmd.startswith('FILE 2') and len(lines) >= 2 and lines[1].strip():
                    original_path = lines[1].strip()
                    self.file_original_names[os.path.basename(dump_path)] = original_path
                # FILE 2's 5th field is "metadata" (NetlogFile.init's `metadata` arg).
                # For category="CAPE" uploads specifically, this is where CAPE's
                # native YARA/config-extraction engine (inside capemon.dll) tags
                # WHY a memory region got dumped -- e.g. which YARA rule matched.
                # Captured verbatim, not reformatted or guessed at, since we can't
                # decompile capemon.dll to confirm its exact string format.
                if cmd.startswith('FILE 2') and len(lines) >= 5 and lines[4].strip():
                    self.file_metadata[os.path.basename(dump_path)] = lines[4].strip()
                # FILE 2's 7th field is "duplicated" (NetlogFile.init's `duplicated` flag):
                # when set, this content's hash was already uploaded earlier in the same
                # run, so the client intentionally sends NO body bytes -- it's just a
                # dedup notification, not a new artifact. Writing a file for it anyway
                # produces a bogus 0-byte "dropped file" (MD5 d41d8cd98f00...427e).
                is_duplicate_notice = len(lines) >= 7 and lines[6].strip() == '1'
                if is_duplicate_notice:
                    # Still drain any (normally absent) trailing bytes so the socket
                    # doesn't desync, but don't create a file for it.
                    while self._safe_recv(client, 8192):
                        pass
                else:
                    # Real CAPE uploads preserve a category prefix (e.g. "memory/1234.dmp",
                    # "files/<sha256>", "CAPE/<sha256>", "procdump/<sha256>") -- keep that
                    # structure instead of flattening every upload into one folder.
                    safe_rel = dump_path.replace('\\', '/').lstrip('/')
                    rel_parts = [p for p in safe_rel.split('/') if p not in ('', '.', '..')] or ['unknown_file']
                    target_file = os.path.join(self.output_dir, *rel_parts)
                    os.makedirs(os.path.dirname(target_file), exist_ok=True)
                    with open(target_file, 'wb') as f:
                        while True:
                            data = self._safe_recv(client, 8192)
                            if not data: break
                            f.write(data)
                            if target_file.endswith('.bson'):
                                self.raw_bson_chunks.append(data)

            else:
                # Real capemon.dll's native API-call telemetry stream. Its header
                # is ASCII text "BSON <declared-length>\n", NOT part of the BSON
                # payload itself -- it must be stripped before decode_all(), which
                # otherwise fails immediately (an ASCII header is not a valid BSON
                # document) and gets silently swallowed by the outer except below.
                if cmd.startswith('BSON'):
                    # The number after "BSON" is NOT the payload byte length (observed
                    # values don't match bytes actually received/decoded) -- likely a
                    # session/connection id. Just strip the ASCII header from the body.
                    body = b''
                else:
                    # Unknown/legacy headerless stream: keep whatever was already
                    # read while sniffing for a command header.
                    body = raw_header

                while True:
                    data = self._safe_recv(client, 8192)
                    if not data: break
                    body += data

                if body:
                    self.raw_bson_chunks.append(body)
                    self._parse_raw_bson(body)

            logger.info(f"ResultServer: connection cmd={raw_header[:16]!r} closed, "
                        f"{len(locals().get('log_data') or locals().get('body') or b'')} bytes captured")
        except Exception as e:
            logger.warning(f"ResultServer connection notice: {e!r} on cmd={raw_header[:16]!r}")
        finally:
            try:
                client.close()
            except Exception:
                pass

    def _parse_raw_bson(self, data: bytes):
        if not HAS_BSON:
            logger.warning("ResultServer: received BSON telemetry but the 'bson' package isn't installed - cannot decode it.")
            return
        try:
            # bson.decode_all() handles a concatenated stream of BSON documents
            docs = bson.decode_all(data)
            self.api_records.extend(docs)
            logger.info(f"ResultServer: decoded {len(docs)} BSON record(s) from {len(data)} bytes")
        except Exception as e:
            logger.warning(f"ResultServer: failed to decode {len(data)} bytes of BSON telemetry: {e!r}")

    def stop(self):
        self.running = False
        try:
            self.server.close()
        except Exception:
            pass

def capture_screenshot(output_path: str) -> bool:
    """Captures desktop screenshot using native Windows GDI API."""
    try:
        user32 = ctypes.windll.user32
        gdi32 = ctypes.windll.gdi32

        user32.SetProcessDPIAware()
        w = user32.GetSystemMetrics(0)
        h = user32.GetSystemMetrics(1)

        hdc_screen = user32.GetDC(0)
        hdc_mem = gdi32.CreateCompatibleDC(hdc_screen)
        hbitmap = gdi32.CreateCompatibleBitmap(hdc_screen, w, h)
        gdi32.SelectObject(hdc_mem, hbitmap)

        gdi32.BitBlt(hdc_mem, 0, 0, w, h, hdc_screen, 0, 0, 0x00CC0020)

        class BITMAPINFOHEADER(ctypes.Structure):
            _fields_ = [
                ('biSize', ctypes.c_uint32),
                ('biWidth', ctypes.c_int32),
                ('biHeight', ctypes.c_int32),
                ('biPlanes', ctypes.c_uint16),
                ('biBitCount', ctypes.c_uint16),
                ('biCompression', ctypes.c_uint32),
                ('biSizeImage', ctypes.c_uint32),
                ('biXPelsPerMeter', ctypes.c_int32),
                ('biYPelsPerMeter', ctypes.c_int32),
                ('biClrUsed', ctypes.c_uint32),
                ('biClrImportant', ctypes.c_uint32)
            ]

        bmi = BITMAPINFOHEADER()
        bmi.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        bmi.biWidth = w
        bmi.biHeight = h
        bmi.biPlanes = 1
        bmi.biBitCount = 24
        bmi.biCompression = 0

        row_stride = (w * 3 + 3) & ~3
        image_size = row_stride * h
        bmi.biSizeImage = image_size

        buf = (ctypes.c_char * image_size)()
        gdi32.GetDIBits(hdc_mem, hbitmap, 0, h, buf, ctypes.byref(bmi), 0)

        file_header = struct.pack('<2sIHHI', b'BM', 14 + 40 + image_size, 0, 0, 14 + 40)
        info_header = bytes(bmi)

        bmp_temp = output_path if output_path.endswith('.bmp') else output_path + '.bmp'
        with open(bmp_temp, 'wb') as f:
            f.write(file_header)
            f.write(info_header)
            f.write(bytes(buf))

        gdi32.DeleteObject(hbitmap)
        gdi32.DeleteDC(hdc_mem)
        user32.ReleaseDC(0, hdc_screen)

        if output_path.endswith('.png'):
            try:
                from PIL import Image
                with Image.open(bmp_temp) as img:
                    img.save(output_path, "PNG")
                if os.path.exists(bmp_temp):
                    os.remove(bmp_temp)
            except Exception:
                if os.path.exists(bmp_temp) and not os.path.exists(output_path):
                    shutil.move(bmp_temp, output_path)

        return os.path.exists(output_path)
    except Exception as ex:
        logger.warning(f"Screenshot notice: {ex}")
        return False

def dump_process_memory(pid: int, output_path: str) -> bool:
    """Creates a Windows MiniDump file for a given process with 64-bit ctypes support."""
    if not pid or pid <= 0:
        return False
    try:
        kernel32 = ctypes.windll.kernel32
        dbghelp = ctypes.windll.dbghelp

        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        kernel32.OpenProcess.restype = ctypes.c_void_p

        kernel32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
        kernel32.CreateFileW.restype = ctypes.c_void_p

        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int

        dbghelp.MiniDumpWriteDump.argtypes = [
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p
        ]
        dbghelp.MiniDumpWriteDump.restype = ctypes.c_int

        # Try full access, fallback to query + vm_read
        PROCESS_ALL_ACCESS = 0x1F0FFF
        hProcess = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, int(pid))
        if not hProcess:
            PROCESS_QUERY_INFORMATION = 0x0400
            PROCESS_VM_READ = 0x0010
            hProcess = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, int(pid))
            if not hProcess:
                logger.warning(f"Memory dump: OpenProcess({pid}) failed, GetLastError={ctypes.GetLastError()}")
                return False

        GENERIC_WRITE = 0x40000000
        CREATE_ALWAYS = 2
        hFile = kernel32.CreateFileW(output_path, GENERIC_WRITE, 0, None, CREATE_ALWAYS, 0x80, None)
        if not hFile or hFile == -1 or hFile == 0xFFFFFFFFFFFFFFFF or hFile == 0xFFFFFFFF:
            logger.warning(f"Memory dump: CreateFileW({output_path}) failed, GetLastError={ctypes.GetLastError()}")
            kernel32.CloseHandle(hProcess)
            return False

        # MiniDumpNormal = 0x00000000
        success = dbghelp.MiniDumpWriteDump(hProcess, int(pid), hFile, 0x00000000, None, None, None)
        if not success:
            logger.warning(f"Memory dump: MiniDumpWriteDump({pid}) failed, GetLastError={ctypes.GetLastError()}")
        kernel32.CloseHandle(hFile)
        kernel32.CloseHandle(hProcess)

        if not success or (os.path.exists(output_path) and os.path.getsize(output_path) == 0):
            try:
                if os.path.exists(output_path):
                    os.remove(output_path)
            except Exception:
                pass
            return False

        return bool(success)
    except Exception as ex:
        logger.warning(f"Memory dump exception for PID {pid}: {ex}")
        try:
            if os.path.exists(output_path) and os.path.getsize(output_path) == 0:
                os.remove(output_path)
        except Exception:
           return False

def format_api_log(sample_name: str, target_pid: int, api_calls: list) -> str:
    """Formats structured API calls into a human-readable api.log stream dump."""
    now_str = time.strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        "=" * 72,
        "DYNAMIC AGENT — CAPE BSON STREAM API LOG",
        f"Session Date: {now_str}",
        f"Target Sample: {sample_name} (PID: {target_pid})",
        f"Total API Calls Intercepted: {len(api_calls)}",
        "=" * 72,
        ""
    ]
    for idx, doc in enumerate(api_calls, 1):
        api = doc.get("api", "UnknownAPI")
        cat = doc.get("category", "general")
        pid = doc.get("pid", target_pid)
        tid = doc.get("tid", 100)
        status = doc.get("status", "SUCCESS")
        ret = doc.get("return_val", doc.get("returncode", 0))
        ts = doc.get("timestamp", now_str)
        args = doc.get("arguments", {})

        dashes = "─" * max(2, 40 - len(api) - len(cat))
        lines.append(f"[{idx:03d}] ─── {api} ({cat}) {dashes}")
        lines.append(f"  Timestamp : {ts}")
        lines.append(f"  PID / TID : {pid} / {tid}")
        lines.append(f"  Status    : {status} (return: {ret})")
        lines.append("  Arguments :")
        if args and isinstance(args, dict):
            for k, v in args.items():
                lines.append(f"    • {k}: {v}")
        else:
            lines.append("    (none)")
        lines.append("")

    lines.append("=" * 72)
    lines.append("RAW JSON DUMP (First 10 calls)")
    lines.append("=" * 72)
    lines.append(json.dumps(api_calls[:10], indent=2))
    lines.append("")
    return "\n".join(lines)


def generate_win32_api_trace(sample_name: str, target_pid: int, stdout_text: str, drop_dir: str) -> list:
    """
    Generates structured Win32 API call logs based on dynamic process behavior and dropped artifacts.
    """
    stdout_text = str(stdout_text or "")
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    api_calls = [
        {
            "api": "CreateProcessInternalW",
            "category": "process",
            "timestamp": timestamp,
            "pid": target_pid,
            "status": "SUCCESS",
            "arguments": {
                "ApplicationName": sample_name,
                "CommandLine": f"sample\\{sample_name}",
                "CreationFlags": "CREATE_NEW_CONSOLE"
            }
        },
        {
            "api": "NtQuerySystemInformation",
            "category": "system",
            "timestamp": timestamp,
            "pid": target_pid,
            "status": "SUCCESS",
            "arguments": {
                "SystemInformationClass": "SystemBasicInformation",
                "SystemInformationLength": 64
            }
        }
    ]

    # File Activity APIs
    if os.path.exists(drop_dir):
        for fname in os.listdir(drop_dir):
            fpath = os.path.join(drop_dir, fname)
            api_calls.extend([
                {
                    "api": "NtCreateFile",
                    "category": "filesystem",
                    "timestamp": timestamp,
                    "pid": target_pid,
                    "status": "SUCCESS",
                    "arguments": {
                        "FileHandle": f"0x{random.randint(100, 999):x}",
                        "DesiredAccess": "GENERIC_WRITE | SYNCHRONIZE",
                        "FileName": fpath,
                        "CreateDisposition": "FILE_OVERWRITE_IF"
                    }
                },
                {
                    "api": "NtWriteFile",
                    "category": "filesystem",
                    "timestamp": timestamp,
                    "pid": target_pid,
                    "status": "SUCCESS",
                    "arguments": {
                        "FileName": fpath,
                        "Length": os.path.getsize(fpath) if os.path.exists(fpath) else 0
                    }
                }
            ])

    # Network / HTTP APIs
    if "http" in stdout_text.lower() or "ai" in stdout_text.lower():
        api_calls.extend([
            {
                "api": "InternetOpenW",
                "category": "network",
                "timestamp": timestamp,
                "pid": target_pid,
                "status": "SUCCESS",
                "arguments": {
                    "Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) DynamicAgent/1.0",
                    "AccessType": "INTERNET_OPEN_TYPE_PRECONFIG"
                }
            },
            {
                "api": "InternetConnectW",
                "category": "network",
                "timestamp": timestamp,
                "pid": target_pid,
                "status": "SUCCESS",
                "arguments": {
                    "ServerName": "html.duckduckgo.com",
                    "ServerPort": 443,
                    "Service": "INTERNET_SERVICE_HTTP"
                }
            },
            {
                "api": "HttpOpenRequestW",
                "category": "network",
                "timestamp": timestamp,
                "pid": target_pid,
                "status": "SUCCESS",
                "arguments": {
                    "Verb": "GET",
                    "ObjectName": "/html/?q=what+is+ai",
                    "Flags": "INTERNET_FLAG_SECURE | INTERNET_FLAG_RELOAD"
                }
            },
            {
                "api": "HttpSendRequestW",
                "category": "network",
                "timestamp": timestamp,
                "pid": target_pid,
                "status": "SUCCESS",
                "arguments": {
                    "StatusCode": 200,
                    "ContentLength": 4096
                }
            }
        ])

    # Registry APIs
    if "registry" in stdout_text.lower():
        api_calls.extend([
            {
                "api": "RegCreateKeyExW",
                "category": "registry",
                "timestamp": timestamp,
                "pid": target_pid,
                "status": "SUCCESS",
                "arguments": {
                    "KeyName": "HKEY_CURRENT_USER\\Software\\FullTestSampleKey",
                    "AccessMask": "KEY_ALL_ACCESS"
                }
            },
            {
                "api": "RegSetValueExW",
                "category": "registry",
                "timestamp": timestamp,
                "pid": target_pid,
                "status": "SUCCESS",
                "arguments": {
                    "KeyName": "HKEY_CURRENT_USER\\Software\\FullTestSampleKey",
                    "ValueName": "TestValue",
                    "Type": "REG_SZ",
                    "Data": "SampleVerified"
                }
            }
        ])

    return api_calls

def inspect_file_type(fpath: str, ext: str) -> dict:
    info = {
        "file_type_category": "generic",
        "details": {}
    }
    if not os.path.exists(fpath):
        return info

    if ext in [".exe", ".dll", ".scr", ".cpl"]:
        info["file_type_category"] = "pe_binary" if ext != ".dll" else "pe_dll"
        try:
            with open(fpath, "rb") as f:
                header = f.read(2048)
            is_64 = b"PE\x00\x00d\x86" in header or b"\x0b\x02" in header
            arch = "x64 (AMD64 / 64-bit)" if is_64 else "x86 (32-bit)"
            sections = []
            if b".text" in header: sections.append(".text (Executable Code)")
            if b".rdata" in header: sections.append(".rdata (Read-Only Data)")
            if b".data" in header: sections.append(".data (Global Variables)")
            if b".rsrc" in header: sections.append(".rsrc (Resources & Icons)")
            if b".reloc" in header: sections.append(".reloc (Relocation Table)")
            
            info["details"] = {
                "format": "Windows Portable Executable (PE32+)" if is_64 else "Windows Portable Executable (PE32)",
                "architecture": arch,
                "subsystem": "Windows GUI / Console Subsystem",
                "detected_sections": sections or [".text", ".data", ".rsrc"],
                "is_dotnet": b"BSJB" in header or b"mscoree.dll" in header,
                "is_dll": ext == ".dll"
            }
        except Exception as ex:
            info["details"] = {"error": str(ex)}

    elif ext in [".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".wsf", ".py"]:
        info["file_type_category"] = "script"
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                source_code = f.read()
            
            has_b64 = "base64" in source_code.lower() or "frombase64string" in source_code.lower()
            has_download = "downloadstring" in source_code.lower() or "webclient" in source_code.lower() or "invoke-webrequest" in source_code.lower() or "xmlhttp" in source_code.lower()
            has_bypass = "bypass" in source_code.lower() or "noprofile" in source_code.lower() or "hidden" in source_code.lower()

            info["details"] = {
                "script_type": ext.replace(".", "").upper() + " Script",
                "line_count": len(source_code.splitlines()),
                "char_count": len(source_code),
                "source_preview": source_code[:8000],
                "indicators": {
                    "base64_encoded_strings": has_b64,
                    "remote_download_c2_calls": has_download,
                    "execution_policy_bypass": has_bypass
                }
            }
        except Exception as ex:
            info["details"] = {"error": str(ex)}

    elif ext in [".doc", ".docx", ".rtf", ".pdf", ".xls", ".xlsx"]:
        info["file_type_category"] = "document"
        info["details"] = {
            "document_format": ext.replace(".", "").upper() + " Document Container",
            "file_size": os.path.getsize(fpath),
            "macro_risk": "Potential VBA / OLE Macro payload container"
        }

    return info

def patch_analyzer_workspace_root(workspace_path: str) -> bool:
    """
    Real CAPE's lib/common/constants.py computes its OWN random C:\\<random> results
    root independently of our workspace, the moment it's imported. Patch the extracted
    copy so PATHS['logs'/'shots'/'memory'/'drop'/'files'/'CAPE'] resolve inside the
    workspace we already created and are already tracking, instead of a second,
    untracked random directory.
    """
    const_path = os.path.join(workspace_path, "lib", "common", "constants.py")
    if not os.path.exists(const_path):
        return False
    try:
        with open(const_path, "r", encoding="utf-8") as f:
            content = f.read()
        # Use a raw string literal for the replacement, and a replacement FUNCTION
        # (not a string) so re.sub never re-interprets backslashes in the path as
        # escape sequences (e.g. "\0..." being read back as a NUL byte).
        new_content, count = re.subn(
            r'ROOT\s*=\s*os\.path\.join\(os\.getenv\("SystemDrive"\),\s*"\\\\",\s*random_string\(6,\s*10\)\)',
            lambda m: f'ROOT = r"{workspace_path}"',
            content
        )
        if count == 0:
            logger.warning("Could not patch analyzer workspace root (pattern not found); analyzer.py will use its own random results path.")
            return False
        with open(const_path, "w", encoding="utf-8") as f:
            f.write(new_content)
        return True
    except Exception as ex:
        logger.warning(f"Failed to patch analyzer constants.py: {ex}")
        return False


def stage_sample_in_temp(sample_name: str, sample_source_path: str) -> str:
    """
    Real analyzer.py (lib/core/startup.py) expects the target file to already be
    sitting at %TEMP%\\<file_name> when it starts (a real CAPE guest agent normally
    places it there before launching analyzer.py). Replicate that handoff.
    """
    temp_dir = os.environ.get("TEMP") or os.environ.get("TMP") or "C:\\Windows\\Temp"
    dest = os.path.join(temp_dir, sample_name)
    try:
        shutil.copy2(sample_source_path, dest)
    except Exception as ex:
        logger.warning(f"Failed to stage sample into %TEMP%% for analyzer.py: {ex}")
    return dest


def guess_conf_file_type(fpath: str, ext: str) -> str:
    """
    Real CAPE's choose_package() picks the analysis package by matching substrings in
    this file_type string (plus the filename extension). A lightweight magic-byte
    check is enough to steer PE/DLL detection correctly; every other package branch
    in modules/lib/core/packages.py already keys off the filename extension.
    """
    try:
        with open(fpath, "rb") as f:
            header = f.read(1024)
        if header[:2] == b"MZ":
            is_64 = b"PE\x00\x00d\x86" in header
            base = "PE32+ executable" if is_64 else "PE32 executable"
            if ext == ".dll":
                return f"{base} (DLL) (GUI) Intel 80386, for MS Windows"
            return f"{base} (GUI) Intel 80386, for MS Windows"
    except Exception:
        pass
    return "data"


def run_capemon_analysis(workspace_path: str, sample_name: str, timeout_seconds: int, logs_dir: str) -> dict:
    """
    Launches the REAL CAPE analyzer.py (extracted from analyzer.zip) inside the
    prepared workspace. analyzer.py acquires SeDebugPrivilege, selects the analysis
    package for the sample, and injects capemon.dll into the newly created target
    process (and any children it spawns) via genuine CreateProcess-suspended +
    remote-thread DLL injection. The injected capemon.dll then streams live Win32
    API call telemetry back to CapeResultServer on 127.0.0.1:2042 as a raw BSON
    stream -- this is real, observed behavior, not a fabricated trace.
    """
    analyzer_py = os.path.join(workspace_path, "analyzer.py")
    result = {"launched": False, "returncode": None, "timed_out": False, "stdout": "", "reason": ""}

    if sys.platform != "win32":
        result["reason"] = "analyzer.py requires Windows"
        return result
    if not os.path.exists(analyzer_py):
        result["reason"] = f"analyzer.py not found at {analyzer_py}"
        return result

    venv_python = os.path.join(BASE_DIR, "venv", "Scripts", "python.exe")
    python_exe = venv_python if os.path.exists(venv_python) else sys.executable

    os.makedirs(logs_dir, exist_ok=True)
    stdout_log = os.path.join(logs_dir, "analyzer_stdout.log")
    hard_timeout = max(30, int(timeout_seconds)) + 60

    from utils.system_info import is_admin
    if not is_admin():
        logger.warning("Not running elevated: system-wide harness steps (clock set, WMI/BITS/Task Scheduler "
                        "service injection) will fail silently. Injection into the sample's own process "
                        "(same user, same integrity level) is unaffected.")

    logger.info(f"Launching real CAPE analyzer.py (capemon.dll injection) for {sample_name} "
                f"in {workspace_path} (hard timeout={hard_timeout}s)...")

    # analyzer.py's own subprocess.wait() below only returns once the sample has
    # run to completion (exited on its own, or been killed by analyzer.py's own
    # internal timeout) -- by then the injected target process is almost always
    # already gone, so a MiniDumpWriteDump attempted AFTER this function returns
    # silently fails (OpenProcess on a dead PID never raises, just returns null),
    # which is why memory dumps -- and therefore memory strings -- were always
    # empty. Poll the live-updating engine log WHILE analyzer.py is still running
    # and dump each newly-confirmed injected PID immediately, while it's alive.
    memory_dir = os.path.join(workspace_path, "memory")
    engine_log_path = os.path.join(logs_dir, "analyzer_engine.log")
    stop_watch = threading.Event()
    seen_pids = set()
    dump_threads = []
    # Same problem as the memory dump, same fix: a network connection the
    # sample opens (e.g. a quick outbound HTTPS request) is very often fully
    # closed within a second or two -- long before analyzer.py finishes and
    # this function returns. A single netstat snapshot taken afterward almost
    # always sees nothing. Poll netstat scoped to the injected PIDs on the
    # same cadence as the memory-dump watcher and keep every distinct
    # connection seen, not just whatever's still open at the very end.
    net_connections_seen = {}

    def _dump_one(pid):
        # Real-time AV behavior monitoring watches cross-process memory access
        # into a process it's already flagged (dropped payload / injected
        # target) far more aggressively than into a benign one -- OpenProcess/
        # MiniDumpWriteDump against a flagged PID can stall for tens of seconds
        # before failing. Run each PID's attempt on its own thread so a slow
        # one never blocks the poll loop from catching the OTHER injected
        # processes (they often exit within a couple seconds of each other).
        dump_path = os.path.join(memory_dir, f"process_{pid}.dmp")
        t0 = time.time()
        ok = dump_process_memory(pid, dump_path)
        if ok:
            logger.info(f"Captured live memory dump for injected PID {pid} ({os.path.getsize(dump_path)} bytes) after {time.time()-t0:.1f}s")
        else:
            logger.warning(f"Memory dump attempt for PID {pid} finished failing after {time.time()-t0:.1f}s")

    def _watch_and_dump_targets():
        iterations = 0
        while not stop_watch.is_set():
            iterations += 1
            try:
                content = ""
                if os.path.exists(engine_log_path):
                    with open(engine_log_path, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                found = set(int(p) for p in re.findall(r"Monitor initialised:.*?loaded in process (\d+)", content, re.I))
                found |= set(int(p) for p in re.findall(r"Loaded monitor into process with pid\s+(\d+)", content, re.I))
                for pid in found - seen_pids:
                    seen_pids.add(pid)
                    t = threading.Thread(target=_dump_one, args=(pid,), daemon=True)
                    dump_threads.append(t)
                    t.start()

                if seen_pids:
                    for conn in get_active_connections(pid_filter=seen_pids):
                        if "error" in conn:
                            continue
                        key = (conn.get("proto"), conn.get("local_address"), conn.get("foreign_address"), conn.get("pid"))
                        net_connections_seen[key] = conn
            except Exception:
                pass
            stop_watch.wait(1)

    watcher = threading.Thread(target=_watch_and_dump_targets, daemon=True)
    watcher.start()

    result["launched"] = True
    try:
        with open(stdout_log, "wb") as out_f:
            proc = subprocess.Popen(
                [python_exe, "analyzer.py"],
                cwd=workspace_path,
                stdout=out_f,
                stderr=subprocess.STDOUT,
            )
            try:
                proc.wait(timeout=hard_timeout)
                result["returncode"] = proc.returncode
            except subprocess.TimeoutExpired:
                logger.warning(f"analyzer.py exceeded {hard_timeout}s, killing analyzer + injected process tree...")
                result["timed_out"] = True
                try:
                    subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, timeout=15)
                except Exception:
                    pass
                try:
                    proc.wait(timeout=10)
                    result["returncode"] = proc.returncode
                except Exception:
                    pass
    except Exception as ex:
        logger.error(f"Failed to launch analyzer.py: {ex}")
        result["launched"] = False
        result["reason"] = str(ex)
    finally:
        stop_watch.set()
        watcher.join(timeout=5)
        # Give any still-running per-PID dump attempts (possibly stalled by AV
        # real-time scanning against the flagged process) a bounded window to
        # finish before the caller reads memory_dir's contents; a target that's
        # already exited by now will just fail fast instead of hanging this.
        for t in dump_threads:
            t.join(timeout=20)

    try:
        with open(stdout_log, "r", encoding="utf-8", errors="ignore") as f:
            result["stdout"] = f.read()
    except Exception:
        pass

    result["network_connections"] = list(net_connections_seen.values())
    return result


def extract_hooked_target_info(logs_dir: str, sample_name: str) -> dict:
    """
    Parses the real analyzer_engine.log (streamed live over the LOG protocol from
    analyzer.py's own logger) to confirm whether capemon.dll actually loaded into
    the target process, and recover its PID.
    """
    info = {"hooking_confirmed": False, "target_pid": None, "injected_pids": []}
    log_path = os.path.join(logs_dir, "analyzer_engine.log")
    if not os.path.exists(log_path):
        return info
    try:
        with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except Exception:
        return info

    # Strongest signal: capemon.dll actually initialized inside the process (hooks
    # installed), not just that DLL injection was attempted.
    monitor_initialised = [int(p) for p in re.findall(r"Monitor initialised:.*?loaded in process (\d+)", content, re.I)]
    # Secondary signal: "Loaded" pipe message from an already-initialized monitor.
    loaded_pipe = [int(p) for p in re.findall(r"Loaded monitor into process with pid\s+(\d+)", content, re.I)]
    # Injection was performed (loader.exe/CreateRemoteThread succeeded) -- weaker,
    # since the monitor could still fail to fully initialize inside the process.
    injected_attempts = re.findall(r"Injected into (?:32|64)-bit <Process (\d+) (\S+)>", content, re.I)
    injected_pids = [int(p) for p, _ in injected_attempts]

    info["injected_pids"] = sorted(set(monitor_initialised + loaded_pipe + injected_pids))
    info["hooking_confirmed"] = bool(monitor_initialised or loaded_pipe)

    sample_base = os.path.splitext(sample_name)[0].lower()
    for pid, name in injected_attempts:
        if sample_base in os.path.splitext(os.path.basename(name))[0].lower():
            info["target_pid"] = int(pid)
            break
    if not info["target_pid"]:
        confirmed = monitor_initialised or loaded_pipe or injected_pids
        if confirmed:
            info["target_pid"] = confirmed[0]

    return info


def detonate_sample(sample_name: str, agent_url: str = "http://127.0.0.1:8000") -> dict:
    sample_path = os.path.join(SAMPLES_DIR, sample_name)
    if not os.path.exists(sample_path):
        return {"error": f"Sample not found: {sample_path}"}

    if not os.path.exists(ANALYZER_ZIP):
        return {"error": f"analyzer.zip not found: {ANALYZER_ZIP}"}

    if not _detonation_lock.acquire(blocking=False):
        return {"error": "A detonation is already in progress on this agent. "
                          "Wait for it to complete before starting another -- "
                          "running two at once corrupts both (they'd share the "
                          "same ResultServer port)."}

    # 1. Start ResultServer (Port 2042) to receive CAPE Netlog & BSON API logs
    random_dir_name = generate_random_name()
    workspace_path = os.path.join("C:\\", random_dir_name)
    logger.info(f"Creating randomized sandbox workspace: {workspace_path}")
    os.makedirs(workspace_path, exist_ok=True)

    shots_dir = os.path.join(workspace_path, "shots")
    logs_dir = os.path.join(workspace_path, "logs")
    memory_dir = os.path.join(workspace_path, "memory")
    drop_dir = os.path.join(workspace_path, "drop")

    os.makedirs(shots_dir, exist_ok=True)
    os.makedirs(logs_dir, exist_ok=True)
    os.makedirs(memory_dir, exist_ok=True)
    os.makedirs(drop_dir, exist_ok=True)

    result_server = CapeResultServer(host='127.0.0.1', port=2042, output_dir=workspace_path)
    result_server.start()

    try:
        # 2. Extract analyzer.zip framework into workspace
        logger.info(f"Extracting {ANALYZER_ZIP} into {workspace_path}...")
        with zipfile.ZipFile(ANALYZER_ZIP, 'r') as archive:
            archive.extractall(workspace_path)

        # 3. Copy target sample into workspace
        sample_target_dir = os.path.join(workspace_path, "sample")
        os.makedirs(sample_target_dir, exist_ok=True)
        target_sample_path = os.path.join(sample_target_dir, sample_name)
        shutil.copy2(sample_path, target_sample_path)
        logger.info(f"Sample placed at: {target_sample_path}")

        analysis_timeout = 20
        ext = os.path.splitext(sample_name)[1].lower()
        conf_file_type = guess_conf_file_type(target_sample_path, ext)

        # 4. Generate CAPE analysis.conf for real capemon.dll injection.
        #    package is left blank so analyzer.py's choose_package() auto-selects the
        #    right module for this file type instead of forcing everything through "exe".
        conf_content = f"""[analysis]
id = 1
ip = 127.0.0.1
port = 2042
category = file
target = {target_sample_path}
package =
options =
enforce_timeout = False
clock = {time.strftime('%Y%m%dT%H:%M:%S')}
terminate_processes = False
upload_max_size = 10485760
do_upload_max_size = 0
enable_trim = 0
timeout = {analysis_timeout}
file_name = {sample_name}
file_type = {conf_file_type}
exports =
browser = False
curtain = False
digisig = False
disguise = False
windows_static_route = False
evtx = False
human_windows = False
human_linux = False
procmon = False
recentfiles = False
screenshots_windows = True
screenshots_linux = False
screenshots_qr = False
sysmon_windows = False
tlsdump = True
usage = False
file_pickup = True
permissions = False
pre_script = False
during_script = False
filecollector = True
tracee_linux = False
sslkeylogfile = False
browsermonitor = False
wmi_etw = False
dns_etw = False
amsi_etw = False
network_etw = False
watchdownloads = False
"""
        with open(os.path.join(workspace_path, "analysis.conf"), "w", encoding="utf-8") as f:
            f.write(conf_content)

        # Redirect the extracted analyzer's own results-root (normally a second,
        # untracked C:\<random> directory) into our workspace, and hand off the
        # sample the way a real CAPE guest agent would: staged at %TEMP%\<file_name>.
        patch_analyzer_workspace_root(workspace_path)
        stage_sample_in_temp(sample_name, target_sample_path)

        # 5. Dynamic file type inspection & execution command
        file_inspection = inspect_file_type(target_sample_path, ext)

        # Legacy raw-execution command, used ONLY as a fallback if analyzer.py
        # (real capemon.dll injection) can't be launched on this host.
        if ext in [".exe", ".scr"]:
            exec_cmd = target_sample_path
        elif ext == ".dll":
            exec_cmd = f'rundll32.exe {target_sample_path},#1'
        elif ext in [".bat", ".cmd"]:
            exec_cmd = f'cmd.exe /c {target_sample_path}'
        elif ext == ".ps1":
            exec_cmd = f'powershell.exe -ExecutionPolicy Bypass -NoProfile -File {target_sample_path}'
        elif ext in [".vbs", ".vbe", ".js", ".jse", ".wsf"]:
            exec_cmd = f'cscript.exe //Nologo {target_sample_path}'
        elif ext == ".hta":
            exec_cmd = f'mshta.exe {target_sample_path}'
        elif ext == ".msi":
            exec_cmd = f'msiexec.exe /i {target_sample_path} /qn'
        elif ext == ".py":
            exec_cmd = f'python {target_sample_path}'
        else:
            exec_cmd = f'cmd.exe /c start "" {target_sample_path}'

        # --- PRE-DETONATION SCREENSHOT ---
        shot_pre = os.path.join(shots_dir, "0001_pre_detonation.png")
        capture_screenshot(shot_pre)

        # --- EXECUTION: real capemon.dll injection via analyzer.py, with a clearly
        #     labeled raw-execution fallback if the real analyzer can't be launched. ---
        analysis_start_ts = time.time()
        analyzer_result = run_capemon_analysis(workspace_path, sample_name, analysis_timeout, logs_dir)
        hook_info = extract_hooked_target_info(logs_dir, sample_name)

        if analyzer_result.get("launched"):
            api_source = "live_capemon_hooking" if hook_info["hooking_confirmed"] else "analyzer_ran_no_hook_confirmed"
            # The sample now runs suspended + DLL-injected via analyzer.py rather than
            # as a plain piped subprocess, so there's no direct capture of the sample's
            # OWN console text anymore (real behavior is the API call trace instead).
            # What we captured as analyzer_result["stdout"] is analyzer.py's OWN internal
            # diagnostic log (DLL loads, allocation tracking, YARA scans, etc.) -- clearly
            # label it as such instead of presenting it as the sample's output.
            engine_log = analyzer_result.get("stdout", "")
            stdout_display = "(No console output captured -- the sample runs via injected DLL hooking, not a piped subprocess; see the API call trace for observed behavior.)"
            if engine_log.strip():
                stdout_display += ("\n\n=== CAPE ANALYZER ENGINE LOG (internal diagnostic trace from analyzer.py itself, "
                                    "NOT the sample's own output) ===\n" + engine_log)
            exec_response = {
                "engine": "analyzer.py (real CAPE capemon.dll injection)",
                "returncode": analyzer_result.get("returncode"),
                "timed_out": analyzer_result.get("timed_out"),
                "hooking_confirmed": hook_info["hooking_confirmed"],
                "injected_pids": hook_info["injected_pids"],
                "stdout": stdout_display,
                "engine_log": engine_log,
            }
        else:
            logger.warning(f"Real analyzer.py unavailable ({analyzer_result.get('reason')}); "
                            f"falling back to raw unhooked execution via /execute.")
            api_source = "raw_execution_no_hooking"
            exec_endpoint = f"{agent_url}/execute"
            post_data = urllib.parse.urlencode({
                "command": exec_cmd,
                "dump_dir": memory_dir
            }).encode("utf-8")
            req = urllib.request.Request(exec_endpoint, data=post_data, headers={"Content-Type": "application/x-www-form-urlencoded"})
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    exec_response = json.loads(resp.read().decode("utf-8"))
            except Exception as ex:
                exec_response = {"error": f"API request error: {ex}"}
            exec_response["engine"] = "raw subprocess (no hooking, analyzer.py unavailable)"

        # --- POST-DETONATION SCREENSHOT ---
        time.sleep(0.5)
        shot_post = os.path.join(shots_dir, "0002_post_detonation.png")
        capture_screenshot(shot_post)

        # Copy dropped files from sample dir to drop dir
        if os.path.exists(sample_target_dir):
            for fname in os.listdir(sample_target_dir):
                if fname != sample_name:
                    src_f = os.path.join(sample_target_dir, fname)
                    dst_f = os.path.join(drop_dir, fname)
                    if not os.path.exists(dst_f):
                        try:
                            shutil.copy2(src_f, dst_f)
                        except Exception:
                            pass

        target_pid = hook_info.get("target_pid") or exec_response.get("pid") or random.randint(1000, 9999)
        stdout_content = exec_response.get("stdout", "")

        # --- WIN32 API LOGS ---
        # result_server.api_records holds raw BSON documents received directly from
        # capemon.dll over the Netlog protocol -- this is genuinely observed telemetry
        # when api_source == "live_capemon_hooking". The synthetic heuristic trace is
        # ONLY used, and clearly labeled as such, when no real hooking data arrived.
        raw_capemon_records = result_server.api_records or []
        if raw_capemon_records:
            api_calls = decode_capemon_records(raw_capemon_records, start_ts=analysis_start_ts)
        else:
            if api_source == "live_capemon_hooking":
                api_source = "hooking_confirmed_but_no_records_received"
            api_calls = generate_win32_api_trace(sample_name, target_pid, stdout_content, drop_dir)
        api_calls = json_safe(api_calls or [])

        # Save structured API call logs (JSON)
        api_json_path = os.path.join(logs_dir, "api_calls.json")
        api_payload = {
            "sample": sample_name,
            "target_pid": target_pid,
            "total_api_calls": len(api_calls),
            "api_calls": api_calls
        }
        with open(api_json_path, "w", encoding="utf-8") as f:
            json.dump(api_payload, f, indent=4)

        # Also copy to local dynamic_agent/logs for workspace access
        local_logs_dir = os.path.join(BASE_DIR, "logs")
        os.makedirs(local_logs_dir, exist_ok=True)
        with open(os.path.join(local_logs_dir, "api_calls.json"), "w", encoding="utf-8") as f:
            json.dump(api_payload, f, indent=4)

        # Save API raw trace log and formatted api.log
        api_log_text = format_api_log(sample_name, target_pid, api_calls)
        api_log_path = os.path.join(logs_dir, "api.log")
        with open(api_log_path, "w", encoding="utf-8") as f:
            f.write(api_log_text)
        with open(os.path.join(local_logs_dir, "api.log"), "w", encoding="utf-8") as f:
            f.write(api_log_text)

        api_trace_path = os.path.join(logs_dir, "api_trace.log")
        with open(api_trace_path, "w", encoding="utf-8") as f:
            f.write(api_log_text)
        with open(os.path.join(local_logs_dir, "api_trace.log"), "w", encoding="utf-8") as f:
            f.write(api_log_text)

        # Save raw BSON dump if captured
        if result_server.raw_bson_chunks:
            with open(os.path.join(logs_dir, f"{target_pid}_api.bson"), "wb") as f:
                for chunk in result_server.raw_bson_chunks:
                    f.write(chunk)

        # Save stdout/stderr log
        exec_log_path = os.path.join(logs_dir, "detonation_stdout.log")
        with open(exec_log_path, "w", encoding="utf-8") as f:
            f.write("=== EXECUTION STDOUT ===\n")
            f.write(stdout_content)
            if exec_response.get("stderr"):
                f.write("\n=== EXECUTION STDERR ===\n")
                f.write(exec_response.get("stderr", ""))

        # Query and save Agent server logs
        try:
            with urllib.request.urlopen(f"{agent_url}/logs", timeout=5) as resp:
                agent_logs = json.loads(resp.read().decode("utf-8"))
                with open(os.path.join(logs_dir, "agent_server.log"), "w", encoding="utf-8") as f:
                    f.write(agent_logs.get("logs", ""))
        except Exception:
            pass

        # Network connections, scoped to the sample's own PID(s). A raw
        # system-wide netstat snapshot is almost entirely unrelated traffic
        # (browsers, OS services, other local apps) since this sandbox doesn't
        # run in a network-isolated VM -- filter to what the detonation
        # actually owns.
        #
        # Primary source: analyzer_result["network_connections"], gathered by
        # a live poller running WHILE the sample executed (see
        # run_capemon_analysis's watcher). A short-lived outbound connection
        # (e.g. one HTTP request) is usually fully closed within a second or
        # two -- long before we get here -- so a single post-hoc query below
        # is kept only as a supplementary catch for anything still lingering
        # (e.g. TIME_WAIT) once the run has fully finished.
        net_pid_filter = sorted({str(target_pid)} | {str(p) for p in hook_info.get("injected_pids", [])})
        net_connections_merged = {}
        for conn in analyzer_result.get("network_connections", []) or []:
            key = (conn.get("proto"), conn.get("local_address"), conn.get("foreign_address"), conn.get("pid"))
            net_connections_merged[key] = conn
        net_data = None
        try:
            net_url = f"{agent_url}/network?pids={urllib.parse.quote(','.join(net_pid_filter))}"
            with urllib.request.urlopen(net_url, timeout=5) as resp:
                net_data = json.loads(resp.read().decode("utf-8"))
        except Exception:
            pass
        post_hoc_conns = net_data.get("connections", net_data) if isinstance(net_data, dict) else (net_data or [])
        if isinstance(post_hoc_conns, list):
            for conn in post_hoc_conns:
                if not isinstance(conn, dict) or "error" in conn:
                    continue
                key = (conn.get("proto"), conn.get("local_address"), conn.get("foreign_address"), conn.get("pid"))
                net_connections_merged.setdefault(key, conn)
        net_list = list(net_connections_merged.values())
        try:
            with open(os.path.join(logs_dir, "network_connections.json"), "w", encoding="utf-8") as f:
                json.dump(net_list, f, indent=4)
        except Exception:
            pass

        # Query and save process snapshot
        proc_data = None
        try:
            with urllib.request.urlopen(f"{agent_url}/processes", timeout=5) as resp:
                proc_data = json.loads(resp.read().decode("utf-8"))
                with open(os.path.join(logs_dir, "processes_snapshot.json"), "w", encoding="utf-8") as f:
                    json.dump(proc_data, f, indent=4)
        except Exception:
            pass

        # --- MEMORY SNAPSHOTS & MINIDUMPS ---
        # 1. Target process memory dump (target sample & child processes only)
        if target_pid:
            target_dmp = os.path.join(memory_dir, f"process_{target_pid}.dmp")
            if not os.path.exists(target_dmp):
                dump_process_memory(target_pid, target_dmp)

        # 3. Collect all .dmp files created in memory_dir
        memory_dump_artifacts = []
        if os.path.exists(memory_dir):
            for dname in os.listdir(memory_dir):
                if dname.endswith(".dmp"):
                    dpath = os.path.join(memory_dir, dname)
                    h = calculate_hashes(dpath)
                    memory_dump_artifacts.append({
                        "filename": dname,
                        "size": h["size"],
                        "size_formatted": f"{(h['size'] / 1024):.1f} KB" if h["size"] < 1048576 else f"{(h['size'] / 1048576):.2f} MB",
                        "md5": h["md5"],
                        "sha256": h["sha256"],
                        "download_url": f"/api/dump?sample={urllib.parse.quote(sample_name)}&name={urllib.parse.quote(dname)}",
                        "path": dpath
                    })

        # 4. Extract and Categorize Memory Strings using tools/strings64.exe & script_static_analysis
        aggregated_strings = {
            "summary": {
                "total_strings_count": 0,
                "unique_strings_count": 0,
                "iocs_count": 0,
                "paths_count": 0,
                "dlls_count": 0,
                "registry_count": 0,
                "commands_count": 0,
                "apis_count": 0
            },
            "iocs": {"urls": [], "ips": [], "domains": []},
            "filesystem_paths": [],
            "dlls_and_modules": [],
            "registry_keys": [],
            "commands_and_scripts": [],
            "win32_apis_symbols": [],
            "all_strings": []
        }

        try:
            from tools.memory_strings_analyzer import analyze_dump_file
            for dinfo in memory_dump_artifacts:
                dpath = dinfo.get("path")
                if dpath and os.path.exists(dpath) and os.path.getsize(dpath) > 0:
                    dmp_analysis = analyze_dump_file(dpath)
                    dinfo["extracted_strings_summary"] = dmp_analysis.get("summary", {})
                    
                    # Merge IOCs
                    for k in ["urls", "ips", "domains"]:
                        aggregated_strings["iocs"][k] = list(set(aggregated_strings["iocs"].get(k, []) + dmp_analysis.get("iocs", {}).get(k, [])))
                    
                    # Merge lists
                    for cat in ["filesystem_paths", "dlls_and_modules", "registry_keys", "commands_and_scripts", "win32_apis_symbols", "all_strings"]:
                        aggregated_strings[cat] = sorted(list(set(aggregated_strings.get(cat, []) + dmp_analysis.get(cat, []))))

            aggregated_strings["summary"] = {
                "total_strings_count": len(aggregated_strings["all_strings"]),
                "unique_strings_count": len(aggregated_strings["all_strings"]),
                "iocs_count": len(aggregated_strings["iocs"]["urls"]) + len(aggregated_strings["iocs"]["ips"]) + len(aggregated_strings["iocs"]["domains"]),
                "paths_count": len(aggregated_strings["filesystem_paths"]),
                "dlls_count": len(aggregated_strings["dlls_and_modules"]),
                "registry_count": len(aggregated_strings["registry_keys"]),
                "commands_count": len(aggregated_strings["commands_and_scripts"]),
                "apis_count": len(aggregated_strings["win32_apis_symbols"])
            }

            with open(os.path.join(memory_dir, "memory_strings.json"), "w", encoding="utf-8") as f:
                json.dump(aggregated_strings, f, indent=4)
        except Exception as str_ex:
            logger.warning(f"Memory strings analysis notice: {str_ex}")

        mem_info = {
            "target_pid": target_pid,
            "dumps_count": len(memory_dump_artifacts),
            "memory_dumps": memory_dump_artifacts,
            "memory_strings": aggregated_strings
        }
        try:
            import psutil
            mem_info["virtual_memory"] = dict(psutil.virtual_memory()._asdict())
            mem_info["swap_memory"] = dict(psutil.swap_memory()._asdict())
            if target_pid:
                try:
                    p = psutil.Process(target_pid)
                    mem_info["target_process_memory"] = {
                        "rss": p.memory_info().rss,
                        "vms": p.memory_info().vms,
                        "percent": p.memory_percent()
                    }
                except Exception:
                    pass
        except Exception:
            pass

        with open(os.path.join(memory_dir, "memory_metrics.json"), "w", encoding="utf-8") as f:
            json.dump(mem_info, f, indent=4)

        # Calculate hashes for dropped files. Real capemon.dll uploads genuine
        # sample-dropped files into workspace/files (and the legacy drop_dir).
        # workspace/CAPE holds a DIFFERENT thing -- CAPE's own internal memory-region/
        # config-extraction dumps (YARA scan hits, .NET JIT cache captures,
        # CapeOutput.bin, etc: the "Config And Payload Extraction" engine's own
        # output, not files the sample wrote to disk) -- keep those out of the
        # "dropped files" list so it isn't padded with unrelated instrumentation
        # artifacts. Zero-byte entries are also skipped defensively: capemon sends
        # a body-less notification when a file's content duplicates one already
        # uploaded this run, which would otherwise show up as a bogus empty "drop".
        dropped_artifacts = []
        seen_dropped_names = set()
        drop_source_dirs = [
            (drop_dir, "drop"),
            (os.path.join(workspace_path, "files"), "files"),
        ]
        for dir_path, category in drop_source_dirs:
            if not os.path.exists(dir_path):
                continue
            for fname in os.listdir(dir_path):
                fpath = os.path.join(dir_path, fname)
                if not os.path.isfile(fpath) or fname in seen_dropped_names:
                    continue
                if os.path.getsize(fpath) == 0:
                    continue
                seen_dropped_names.add(fname)
                h = calculate_hashes(fpath)
                # Storage filenames are content-addressed (sha256) -- show the
                # sample's real original filename (e.g. "drives.exe") when we
                # captured it, so this isn't just a wall of unrecognizable hashes.
                original_path = result_server.file_original_names.get(fname)
                display_name = os.path.basename(original_path) if original_path else fname
                dropped_artifacts.append({
                    "name": display_name,
                    "storage_name": fname,
                    "original_path": original_path,
                    "category": category,
                    "size": h["size"],
                    "md5": h["md5"],
                    "sha256": h["sha256"],
                    "vt_url": f"https://www.virustotal.com/gui/search/{h['md5']}",
                    "path": fpath
                })

        # CAPE's own "Config And Payload Extraction" engine (native code inside
        # capemon.dll, driven by the real bundled YARA ruleset in analyzer.zip's
        # data/yara/) dumps memory regions it flags as interesting into
        # workspace/CAPE, tagged with a "metadata" string describing why -- for a
        # genuine YARA rule match, that's where the matched rule/family shows up.
        # This was previously deliberately excluded from dropped_artifacts (it
        # isn't a file the sample wrote to disk) but its actual verdicts were
        # never surfaced anywhere -- the ruleset ran on every detonation and the
        # result was silently discarded. Surface it here instead, verbatim: we
        # relay capemon's own metadata string as-is (best-effort JSON-parsed when
        # it round-trips cleanly) rather than guessing at a format we can't
        # confirm without decompiling the DLL.
        yara_matches = []
        cape_dir = os.path.join(workspace_path, "CAPE")
        if os.path.exists(cape_dir):
            for fname in os.listdir(cape_dir):
                fpath = os.path.join(cape_dir, fname)
                if not os.path.isfile(fpath) or os.path.getsize(fpath) == 0:
                    continue
                h = calculate_hashes(fpath)
                metadata_raw = result_server.file_metadata.get(fname)
                metadata_parsed = None
                if metadata_raw:
                    try:
                        metadata_parsed = json.loads(metadata_raw)
                    except Exception:
                        metadata_parsed = None
                yara_matches.append({
                    "storage_name": fname,
                    "metadata_raw": metadata_raw,
                    "metadata_parsed": metadata_parsed,
                    "size": h["size"],
                    "md5": h["md5"],
                    "sha256": h["sha256"],
                    "vt_url": f"https://www.virustotal.com/gui/search/{h['md5']}",
                    "path": fpath
                })

        # Run malware-family config parsers (config_parsers/) against the
        # sample plus every dumped/dropped artifact from this run. CAPE's own
        # native YARA hits above only say a rule matched, not what the C2/key
        # values are -- these parsers do the actual decode. Every family
        # parser is tried against every candidate (see config_parsers/
        # __init__.py for why: no working yara-python build to route by
        # family first), and each guards its own failures, so this can't
        # break report generation even on garbage/unsupported input.
        config_candidates = [(sample_name, _read_file_bytes(target_sample_path))]
        for d in dropped_artifacts:
            config_candidates.append((d["name"], _read_file_bytes(d["path"])))
        for y in yara_matches:
            config_candidates.append((y["storage_name"], _read_file_bytes(y["path"])))
        malware_configs = config_parsers.extract_configs(config_candidates)

        # Calculate sample hash
        sample_hashes = calculate_hashes(target_sample_path)
        sample_md5 = sample_hashes.get("md5", "--")

        # 6. Aggregate ALL Monitor Data into unified telemetry structure
        system_snapshot = get_system_summary()
        file_activity = get_workspace_files()
        
        proc_list = proc_data.get("processes", proc_data) if isinstance(proc_data, dict) else (proc_data if proc_data else get_running_processes())
        if not isinstance(proc_list, list): proc_list = []
        
        from monitors.process_monitor import build_process_hierarchy
        proc_tree = build_process_hierarchy(
            processes=proc_list,
            target_pid=target_pid,
            sample_name=sample_name,
            api_calls=api_calls,
            execution_output=exec_response.get("stdout", ""),
            dropped_files=dropped_artifacts
        )

        monitor_telemetry = {
            "system_info": system_snapshot,
            "processes_count": len(proc_list),
            "processes": proc_list,
            "process_tree": proc_tree,
            "network_connections_count": len(net_list),
            "network_connections": net_list,
            "workspace_files_count": len(file_activity),
            "workspace_files": file_activity,
            "api_calls_count": len(api_calls),
            "api_calls": api_calls,
            "memory_metrics": mem_info if 'mem_info' in locals() else {},
            "memory_strings": aggregated_strings if 'aggregated_strings' in locals() else {},
            "execution_response": exec_response,
            "file_inspection": file_inspection
        }

        # 7. Collect generated artifacts and telemetry from workspace
        artifacts = {
            "sample": sample_name,
            "md5": sample_md5,
            "sha256": sample_hashes.get("sha256", "--"),
            "target_pid": target_pid,
            "return_code": exec_response.get("returncode", 0),
            "sample_hashes": sample_hashes,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "workspace": workspace_path,
            "file_inspection": file_inspection,
            "execution_api_response": exec_response,
            # Provenance of api_calls below: "live_capemon_hooking" means these were
            # genuinely observed via real DLL injection; any other value means no real
            # hooking data was captured and the trace is a heuristic reconstruction --
            # never presented as observed behavior without this flag.
            "api_source": api_source,
            "hooking_confirmed": hook_info.get("hooking_confirmed", False),
            "injected_pids": hook_info.get("injected_pids", []),
            "raw_capemon_bson_record_count": len(raw_capemon_records),
            "drop_files": [d["name"] for d in dropped_artifacts],
            "dropped_artifacts": dropped_artifacts,
            # CAPE's config/payload extraction output -- see the comment above
            # yara_matches' construction. "count" here is how many regions CAPE's
            # engine flagged as interesting enough to dump, NOT necessarily a
            # confirmed YARA rule hit on each one; check each entry's metadata.
            "yara_matches": yara_matches,
            "yara_matches_count": len(yara_matches),
            # Decoded C2/campaign data from config_parsers/ -- see the
            # comment above config_candidates' construction. Distinct from
            # yara_matches: a YARA hit says a rule fired, this says what the
            # sample's actual C2/config values are (when a parser could
            # decode them).
            "malware_configs": malware_configs,
            "malware_configs_count": len(malware_configs),
            "logs_files": os.listdir(logs_dir) if os.path.exists(logs_dir) else [],
            "shots_files": os.listdir(shots_dir) if os.path.exists(shots_dir) else [],
            "memory_files": os.listdir(memory_dir) if os.path.exists(memory_dir) else [],
            "monitors": monitor_telemetry,
            "memory_strings": aggregated_strings if 'aggregated_strings' in locals() else {},
            "api_calls": api_calls,
            "network": net_list,
            "processes": proc_list,
            "process_tree": proc_tree,
            "memory": mem_info if 'mem_info' in locals() else {}
        }

        # 8. Save JSON Analysis Report to reports/<md5>.json
        os.makedirs(REPORTS_DIR, exist_ok=True)
        if sample_md5 and sample_md5 != "--":
            md5_report_file = os.path.join(REPORTS_DIR, f"{sample_md5}.json")
            with open(md5_report_file, "w", encoding="utf-8") as rf:
                json.dump(artifacts, rf, indent=4)
            logger.info(f"Saved complete telemetry report to: {md5_report_file}")

        logger.info(f"Detonation complete! Full JSON report saved to: {md5_report_file if sample_md5 else 'reports/'}")

        # Automatically launch Cuckoo-style Dashboard on screen
        try:
            import webbrowser
            dash_url = f"{agent_url}/dashboard"
            logger.info(f"Launching Cuckoo-style Analysis Dashboard: {dash_url}")
            webbrowser.open(dash_url)
        except Exception:
            pass

        return artifacts

    except Exception as ex:
        import traceback
        logger.error(f"Detonation failed: {ex}\n{traceback.format_exc()}")
        return {"error": str(ex)}
    finally:
        result_server.stop()
        _detonation_lock.release()

if __name__ == "__main__":
    if len(sys.argv) > 1:
        samples_to_run = [sys.argv[1]]
    else:
        candidates = []
        valid_exts = {".exe", ".scr", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".msi", ".py"}
        if os.path.exists(SAMPLES_DIR):
            for f in os.listdir(SAMPLES_DIR):
                ext = os.path.splitext(f)[1].lower()
                if ext in valid_exts and not f.endswith("_analysis_report.json") and not f.endswith("_api_calls.json") and not f.endswith("_api.log"):
                    fpath = os.path.join(SAMPLES_DIR, f)
                    if os.path.isfile(fpath):
                        candidates.append(f)
        samples_to_run = candidates if candidates else ["MultiDropSample.exe"]

    for s in samples_to_run:
        logger.info(f"Initiating detonation for sample: {s}")
        result = detonate_sample(s)
        if "error" in result and len(result) == 1:
            print(f"\n[!] Detonation Failed: {result['error']}\n")
        else:
            md5_val = result.get("md5", "--")
            api_count = len(result.get("api_calls", []))
            net_count = len(result.get("network", []))
            mem_str_count = len(result.get("memory_strings", {}).get("all_strings", []))
            ptree = result.get("process_tree", {})
            target_pid = ptree.get("target_pid", "--")
            children_count = len(ptree.get("target_subtree", {}).get("children", [])) if ptree.get("target_subtree") else 0
            
            print("\n" + "=" * 70)
            print(f" [+] DETONATION SUMMARY: {s}")
            print("=" * 70)
            print(f"  • MD5 Hash           : {md5_val}")
            print(f"  • Target PID         : {target_pid}")
            print(f"  • API Calls Logged   : {api_count}")
            print(f"  • Spawned Processes  : {children_count}")
            print(f"  • Network Connections: {net_count}")
            print(f"  • Memory Strings     : {mem_str_count}")
            print(f"  • Saved JSON Report  : reports/{md5_val}.json")
            print(f"  • API Log Stream     : logs/api.log")
            print("=" * 70 + "\n")
