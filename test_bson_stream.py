"""
BSON Stream Tester & Dumper for Dynamic Agent CapeResultServer.

Tests:
  1. bson import availability
  2. bson.encode / bson.decode round-trip
  3. CapeResultServer on port 2042 connectivity
  4. Sends a synthetic BSON document stream (simulating a CAPE analyzer hook)
  5. Reads back all received documents and dumps them to logs/api.log

Usage:
    venv\\Scripts\\python.exe test_bson_stream.py
"""

import os
import sys
import io

# Force UTF-8 output on Windows to prevent charmap errors with Unicode
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')
import json
import time
import socket
import struct
import threading

# ── Inject embedded libs ──────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LIBS_DIR = os.path.join(BASE_DIR, "libs")
LOG_DIR  = os.path.join(BASE_DIR, "logs")
os.makedirs(LOG_DIR, exist_ok=True)

if LIBS_DIR not in sys.path:
    sys.path.insert(0, LIBS_DIR)

API_LOG = os.path.join(LOG_DIR, "api.log")

# ── ANSI colours ──────────────────────────────────────────────────────────────
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

def ok(msg):   print(f"  {GREEN}[PASS]{RESET} {msg}")
def fail(msg): print(f"  {RED}[FAIL]{RESET} {msg}")
def info(msg): print(f"  {CYAN}[INFO]{RESET} {msg}")
def warn(msg): print(f"  {YELLOW}[WARN]{RESET} {msg}")

# ─────────────────────────────────────────────────────────────────────────────
# STEP 1 — BSON import test
# ─────────────────────────────────────────────────────────────────────────────
print(f"\n{BOLD}{'='*62}{RESET}")
print(f"{BOLD}  Dynamic Agent — BSON Stream Test & Dumper{RESET}")
print(f"{BOLD}{'='*62}{RESET}\n")

print(f"{BOLD}[STEP 1] BSON library import{RESET}")
try:
    import bson
    ok(f"bson imported from: {bson.__file__}")
    ok(f"bson.has_c() = {bson.has_c()}")
except ImportError as e:
    fail(f"Cannot import bson: {e}")
    sys.exit(1)

# ─────────────────────────────────────────────────────────────────────────────
# STEP 2 — bson.encode / bson.decode round-trip
# ─────────────────────────────────────────────────────────────────────────────
print(f"\n{BOLD}[STEP 2] BSON encode / decode round-trip{RESET}")
TEST_DOC = {
    "api":       "NtCreateFile",
    "category":  "filesystem",
    "pid":       1234,
    "status":    "SUCCESS",
    "arguments": {"FileName": "C:\\drop\\test.exe", "DesiredAccess": "GENERIC_WRITE"},
    "timestamp": "2026-08-25 11:00:00"
}

try:
    encoded = bson.encode(TEST_DOC)
    ok(f"bson.encode() → {len(encoded)} bytes")
except Exception as e:
    fail(f"bson.encode() failed: {e}")
    sys.exit(1)

try:
    decoded = bson.decode(encoded)
    assert decoded["api"] == TEST_DOC["api"], "api field mismatch"
    assert decoded["pid"] == TEST_DOC["pid"], "pid field mismatch"
    ok(f"bson.decode() → api={decoded['api']!r}, pid={decoded['pid']}")
except Exception as e:
    fail(f"bson.decode() failed: {e}")
    sys.exit(1)

try:
    all_docs = bson.decode_all(encoded + encoded)
    assert len(all_docs) == 2, f"expected 2 docs, got {len(all_docs)}"
    ok(f"bson.decode_all() → {len(all_docs)} docs from concatenated stream ✓")
except Exception as e:
    fail(f"bson.decode_all() failed: {e}")
    sys.exit(1)

# ─────────────────────────────────────────────────────────────────────────────
# STEP 3 — Start a local ResultServer on port 2042
# ─────────────────────────────────────────────────────────────────────────────
print(f"\n{BOLD}[STEP 3] Start CapeResultServer on port 2042{RESET}")

received_docs   = []
received_raw    = []
server_ready    = threading.Event()
server_error    = []

def result_server_thread():
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 2042))
        srv.listen(5)
        srv.settimeout(10)
        server_ready.set()
        info("ResultServer listening on 127.0.0.1:2042")

        while True:
            try:
                conn, addr = srv.accept()
            except socket.timeout:
                break
            except Exception:
                break

            # Read all data from client
            chunks = []
            conn.settimeout(3)
            try:
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    chunks.append(data)
            except socket.timeout:
                pass
            finally:
                conn.close()

            raw = b"".join(chunks)
            if raw:
                received_raw.append(raw)
                # Decode all BSON documents in this stream chunk
                try:
                    docs = bson.decode_all(raw)
                    received_docs.extend(docs)
                except Exception as ex:
                    warn(f"BSON decode error on received chunk: {ex}")
        srv.close()
    except Exception as e:
        server_error.append(str(e))
        server_ready.set()  # unblock waiter

t = threading.Thread(target=result_server_thread, daemon=True)
t.start()
server_ready.wait(timeout=5)

if server_error:
    fail(f"ResultServer failed to start: {server_error[0]}")
    sys.exit(1)
else:
    ok("ResultServer started successfully on port 2042")

# ─────────────────────────────────────────────────────────────────────────────
# STEP 4 — Send a synthetic BSON API call stream (simulates CAPE agent hook)
# ─────────────────────────────────────────────────────────────────────────────
print(f"\n{BOLD}[STEP 4] Send synthetic BSON API call stream{RESET}")

SYNTHETIC_API_CALLS = [
    {
        "api":       "NtCreateFile",
        "category":  "filesystem",
        "pid":       9999,
        "tid":       100,
        "status":    "SUCCESS",
        "return_val": 0,
        "arguments": {
            "FileName":       "C:\\drop\\payload.exe",
            "DesiredAccess":  "GENERIC_WRITE | SYNCHRONIZE",
            "CreateDisposition": "FILE_OVERWRITE_IF",
            "FileHandle":     "0x1a4"
        },
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
    },
    {
        "api":       "NtWriteFile",
        "category":  "filesystem",
        "pid":       9999,
        "tid":       100,
        "status":    "SUCCESS",
        "return_val": 0,
        "arguments": {
            "FileName":  "C:\\drop\\payload.exe",
            "Length":    40960,
            "ByteOffset": 0
        },
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
    },
    {
        "api":       "CreateProcessInternalW",
        "category":  "process",
        "pid":       9999,
        "tid":       100,
        "status":    "SUCCESS",
        "return_val": 1,
        "arguments": {
            "ApplicationName": "C:\\drop\\payload.exe",
            "CommandLine":     "\"C:\\drop\\payload.exe\" --silent",
            "CreationFlags":   "CREATE_NEW_CONSOLE | CREATE_SUSPENDED"
        },
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
    },
    {
        "api":       "InternetOpenW",
        "category":  "network",
        "pid":       9999,
        "tid":       101,
        "status":    "SUCCESS",
        "return_val": 1,
        "arguments": {
            "Agent":      "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "AccessType": "INTERNET_OPEN_TYPE_PRECONFIG",
            "Flags":      0
        },
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
    },
    {
        "api":       "InternetConnectW",
        "category":  "network",
        "pid":       9999,
        "tid":       101,
        "status":    "SUCCESS",
        "return_val": 1,
        "arguments": {
            "ServerName": "malicious-c2-example.com",
            "ServerPort": 443,
            "Service":    "INTERNET_SERVICE_HTTP"
        },
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
    },
    {
        "api":       "RegCreateKeyExW",
        "category":  "registry",
        "pid":       9999,
        "tid":       100,
        "status":    "SUCCESS",
        "return_val": 0,
        "arguments": {
            "KeyName":    "HKEY_CURRENT_USER\\Software\\Persistence\\Startup",
            "AccessMask": "KEY_ALL_ACCESS",
            "Disposition": "REG_CREATED_NEW_KEY"
        },
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
    },
    {
        "api":       "NtQuerySystemInformation",
        "category":  "system",
        "pid":       9999,
        "tid":       100,
        "status":    "SUCCESS",
        "return_val": 0,
        "arguments": {
            "SystemInformationClass": "SystemBasicInformation",
            "SystemInformationLength": 64
        },
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
    },
]

# Encode all docs and concatenate into one binary stream (as CAPE agent does)
stream_bytes = b"".join(bson.encode(doc) for doc in SYNTHETIC_API_CALLS)
info(f"Encoded {len(SYNTHETIC_API_CALLS)} BSON docs → {len(stream_bytes)} bytes total")

time.sleep(0.3)  # Let server settle

try:
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(("127.0.0.1", 2042))
    client.sendall(stream_bytes)
    client.close()
    ok(f"Sent {len(stream_bytes)} bytes BSON stream to port 2042")
except Exception as e:
    fail(f"Could not connect/send to port 2042: {e}")
    sys.exit(1)

# Give server time to receive and decode
time.sleep(1.5)

# ─────────────────────────────────────────────────────────────────────────────
# STEP 5 — Verify received docs & dump to logs/api.log
# ─────────────────────────────────────────────────────────────────────────────
print(f"\n{BOLD}[STEP 5] Verify received BSON docs & dump to api.log{RESET}")

if not received_docs:
    fail("No BSON documents received by the ResultServer!")
    warn("The BSON stream DID NOT reach the server — check port conflicts or firewall.")
    sys.exit(1)

ok(f"Received {len(received_docs)} BSON document(s) from stream")

# Verify fields
for i, doc in enumerate(received_docs):
    assert "api" in doc, f"Doc {i}: missing 'api' field"
    assert "category" in doc, f"Doc {i}: missing 'category' field"
    assert "pid" in doc, f"Doc {i}: missing 'pid' field"
ok(f"All {len(received_docs)} docs have required fields (api, category, pid) ✓")

# ── Build api.log ─────────────────────────────────────────────────────────────
timestamp_header = time.strftime("%Y-%m-%d %H:%M:%S")
divider = "=" * 72

lines = [
    f"{divider}\n",
    f"  DYNAMIC AGENT — BSON API STREAM LOG\n",
    f"  Generated   : {timestamp_header}\n",
    f"  Source      : CAPE ResultServer port 2042 (live BSON stream)\n",
    f"  Total Docs  : {len(received_docs)}\n",
    f"  Raw Bytes   : {sum(len(r) for r in received_raw)}\n",
    f"{divider}\n\n",
]

# Human-readable trace
for idx, doc in enumerate(received_docs, 1):
    api      = doc.get("api", "UNKNOWN")
    category = doc.get("category", "?").upper()
    pid      = doc.get("pid", "?")
    tid      = doc.get("tid", "?")
    status   = doc.get("status", "?")
    rv       = doc.get("return_val", "?")
    ts       = doc.get("timestamp", "?")
    args     = doc.get("arguments", {})

    lines.append(f"[{idx:03d}] ─── {api}  [{category}]\n")
    lines.append(f"       Timestamp  : {ts}\n")
    lines.append(f"       PID        : {pid}   TID: {tid}\n")
    lines.append(f"       Status     : {status}   Return: {rv}\n")
    lines.append(f"       Arguments  :\n")
    for k, v in args.items():
        lines.append(f"           {k:<22} = {v}\n")
    lines.append("\n")

lines.append(f"{divider}\n")
lines.append(f"  RAW JSON DUMP\n")
lines.append(f"{divider}\n\n")

# Full JSON dump of every decoded document
for idx, doc in enumerate(received_docs, 1):
    # bson may include non-serialisable types (ObjectId, Int64, etc.)
    # Use a safe fallback serialiser
    def safe_default(obj):
        return str(obj)
    lines.append(f"--- Document {idx:03d} ---\n")
    lines.append(json.dumps(doc, indent=4, default=safe_default))
    lines.append("\n\n")

log_content = "".join(lines)

with open(API_LOG, "w", encoding="utf-8") as f:
    f.write(log_content)

ok(f"Dumped full stream to: {API_LOG}")
info(f"  → {len(log_content)} characters written")

# ─────────────────────────────────────────────────────────────────────────────
# SUMMARY
# ─────────────────────────────────────────────────────────────────────────────
print(f"\n{BOLD}{'='*62}{RESET}")
print(f"{BOLD}  BSON STREAM TEST — SUMMARY{RESET}")
print(f"{BOLD}{'='*62}{RESET}")
print(f"  bson import      : {GREEN}OK{RESET}")
print(f"  encode/decode    : {GREEN}OK{RESET}")
print(f"  decode_all       : {GREEN}OK{RESET}")
print(f"  ResultServer     : {GREEN}OK (port 2042){RESET}")
print(f"  Stream send/recv : {GREEN}OK{RESET}")
print(f"  Docs received    : {GREEN}{len(received_docs)}{RESET}")
print(f"  api.log written  : {GREEN}{API_LOG}{RESET}")
print(f"{BOLD}{'='*62}{RESET}\n")

print(f"{CYAN}Preview of first 3 decoded API calls:{RESET}")
for i, doc in enumerate(received_docs[:3], 1):
    print(f"  [{i}] {doc.get('api')} ({doc.get('category')}) — PID {doc.get('pid')}")
print()
