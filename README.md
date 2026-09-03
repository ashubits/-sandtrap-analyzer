# 🪤 SandTrap

**A Windows dynamic malware analysis sandbox with *real* API hooking — not fabricated traces.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform: Windows](https://img.shields.io/badge/platform-Windows-0078D6.svg)](#requirements)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](#requirements)
[![Status: Research Tool](https://img.shields.io/badge/status-research%20tool-orange.svg)](#-disclaimer--intended-use)

> [!WARNING]
> **Only ever run detonations inside an isolated, disposable environment —
> a VM or dedicated sandbox host with no network path to anything you care
> about, snapshotted so you can revert it after every run.**
> SandTrap injects into and executes real malware. It performs genuine
> process injection, cross-process memory access, and — with elevated
> privileges — host-level harness steps (system clock changes, service
> manipulation). None of this is sandboxed *by SandTrap itself*; the
> isolation has to come from the environment you run it in.
> **Never run this on your primary machine, a host with sensitive data or
> credentials, or anything connected to a production network.** Take a VM
> snapshot before every detonation and revert to it afterward.

SandTrap detonates a Windows binary (`.exe`, `.dll`, `.ps1`, `.bat`, `.js`, …)
in an isolated, disposable workspace, injects the real **CAPEv2 `capemon.dll`**
hooking engine into the target process tree, and streams back genuinely
observed telemetry — Win32/Nt API calls with real arguments, dropped files,
live memory dumps, network activity, and extracted IOCs — through a
Cuckoo-style web dashboard. No stdout keyword-matching, no invented API
traces: every call in the log is something the sample actually did.

---

## Why SandTrap

Most lightweight "detonation" scripts fake the interesting part: they run the
sample, grep its console output for suspicious keywords, and present that as
an "API trace." SandTrap doesn't. It drives the real CAPEv2 `analyzer.py`
harness, which suspends-and-injects `capemon.dll` into the sample (and every
child process it spawns), decodes the live BSON telemetry stream that DLL
sends back over the wire, and reports exactly what was intercepted — including
when *nothing* was confirmed, so you're never looking at a trace that quietly
became fiction.

## Features

- 🪝 **Real API hooking, not heuristics** — genuine `capemon.dll` injection via
  CAPEv2's `analyzer.py`, decoding the live Netlog/BSON call stream (API name,
  category, arguments, return value, thread, timestamp) as it's intercepted.
- 🧠 **Live memory forensics** — dumps injected processes' memory *while
  they're still running* (not after the fact, when they've already exited),
  then extracts and categorizes strings: IOCs, filesystem paths, loaded
  DLLs/modules, registry keys, commands, and Win32 API symbols.
- 📦 **Dropped-file capture** — every file the sample writes to disk is pulled
  back with its real original filename, hashes (MD5/SHA256), and a
  one-click VirusTotal lookup link.
- 🌐 **Network visibility** — connections opened by the sample and its
  children, scoped to the detonation (not full host noise).
- 🔓 **Malware family config parsing** — decodes C2 addresses/campaign IDs
  from the sample and any dumped/dropped artifact for five families
  (AgentTesla, RedLine, Cobalt Strike Beacon, QakBot, AsyncRAT), ported from
  CAPEv2's own community config parsers. See `config_parsers/` — each family
  module documents its own decode approach and dependencies; every family is
  tried against every candidate blob, best-effort, and a failure in one
  never blocks another or the rest of the report.
- 🖥️ **Cuckoo-style web dashboard** — submit a sample, watch it detonate, and
  browse the full report (API calls, dropped files, memory strings, process
  tree, screenshots) in your browser.
- 🔒 **Serialized, single-flight detonations** — a lock guards the shared
  ResultServer port so two overlapping runs can't corrupt each other's
  telemetry.
- 🧳 **Disposable, randomized workspaces** — each run gets a fresh
  `C:\<random>` sandbox directory; nothing persists across detonations unless
  you keep the report.
- 📴 **Offline-first setup** — dependencies vendor into `libs/`/`wheels/` for
  environments without internet access.

## How it works

```
  submit sample                 real CAPEv2 analyzer.py
 ───────────────►  detonator.py ─────────────────────────► target process
                        │          (suspend + inject           │  + children
                        │           capemon.dll)                │
                        │                                        │ live BSON /
                        ▼                                        │ Netlog stream
                 CapeResultServer  ◄─────────────────────────────┘
                 (127.0.0.1:2042)
                        │
                        ▼
        decoded API calls · dropped files · live memory dumps
        · IOCs/strings · network activity · process tree
                        │
                        ▼
              reports/<md5>.json  ──►  web dashboard
```

A background watcher polls the analyzer's live engine log *while the sample
is still executing* and dumps each newly-hooked process's memory immediately
— by the time `analyzer.py` finishes and the target has exited, it's already
too late to capture anything useful, so SandTrap doesn't wait.

## Requirements

- **Windows 10/11** (the analyzer, hooking engine, and memory-dump APIs are
  all Windows-native — this does not run on Linux/macOS)
- **Python 3.10+**
- Administrator privileges recommended (system-wide harness steps — clock
  manipulation, service-based anti-evasion tricks — silently no-op without
  elevation; injection into the sample's own process still works either way)
- Windows Defender (or your AV) configured to exclude the analyzer engine —
  `setup.bat` attempts this automatically; see [Setup](#setup) below

## Quick Start

> [!IMPORTANT]
> Before running `setup.bat` or detonating anything, confirm you are on an
> **isolated VM/sandbox host**, not your regular machine. See the warning
> above and [Disclaimer & Intended Use](#️-disclaimer--intended-use).

### Setup

```bat
setup.bat
```

This creates an isolated `venv`, installs dependencies (offline from
`./wheels` if present, otherwise from PyPI), and attempts to add a Windows
Defender process exclusion for the analyzer engine — real-time AV heuristics
reliably quarantine `capemon.dll` on extraction, which silently breaks
hooking. If Defender's Tamper Protection is on, `setup.bat` will tell you and
print the manual steps (Windows Security GUI is the only thing that works
past Tamper Protection).

### Launch the dashboard

```bat
dashboard.bat
```

Open **http://127.0.0.1:8000/dashboard**, drop in a sample, and detonate.
The dashboard cleans the previous run, executes the sample in a fresh
sandbox, and renders the full report — API calls, dropped files, memory
strings, network activity, process tree, screenshots — as soon as it lands.

### Or drive it from the command line

```bat
run_detonator.bat MultiDropSample.exe
```

## API

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/status` | Current agent state (`init`, `running`, `complete`, `failed`) |
| `GET` | `/system` | Host environment info + admin/elevation status |
| `GET` | `/processes` | Snapshot of running processes |
| `GET` | `/network?pids=` | Active connections, optionally scoped to given PIDs |
| `GET` | `/logs` | Agent daemon logs |
| `POST` | `/execute` | Run an arbitrary command (no hooking — raw execution) |
| `POST` | `/api/detonate` | Detonate a sample already in `samples/` |
| `POST` | `/api/upload_and_detonate` | Upload + detonate in one call |
| `POST` | `/api/clean` | Reset logs, reports, and workspaces |
| `GET` | `/api/reports` | List saved reports |
| `GET` | `/api/report?md5=` | Fetch a full report by sample MD5 |
| `GET` | `/api/apilog`, `/api/apilog/json` | Raw/decoded API call trace for a run |
| `GET` | `/api/memory_strings` | Categorized memory-string extraction results |
| `GET` | `/api/dump?sample=&name=` | Download a raw memory dump (`.dmp`) |
| `GET` | `/api/shot` | Pre/post-detonation screenshots |
| `GET`/`POST` | `/dashboard` | The web UI itself |

## Project layout

```
sandtrap/
├── agent.py                    # CLI entry point / daemon launcher
├── server.py                   # Threaded HTTP API + dashboard server
├── detonator.py                # Core detonation engine: workspace setup,
│                                #   analyzer.py orchestration, ResultServer,
│                                #   BSON telemetry decoding, report assembly
├── config.py                   # Paths & global settings
├── analyzer.zip                # Bundled CAPEv2 analyzer + capemon.dll
│                                #   (see THIRD_PARTY_NOTICES.md — GPL-3.0)
├── monitors/                   # process / file / network monitoring
├── utils/                      # logging, system info helpers
├── tools/                      # memory-string extraction & static analysis
├── static/dashboard.html       # Cuckoo-style web dashboard UI
├── setup.bat                   # One-click offline-capable environment setup
├── configure_defender_exclusion.ps1
├── run.bat / dashboard.bat / start_agent.bat / clean.bat / run_detonator.bat
├── samples/                    # (gitignored) drop your own binaries here
├── reports/                    # (gitignored) generated JSON reports
├── logs/ workspace/            # (gitignored) runtime output
└── libs/ wheels/                # vendored deps for offline setup
```

## ⚠️ Disclaimer & Intended Use

**Strict advice: run every detonation inside an isolated, disposable
environment.** SandTrap detonates real, potentially malicious binaries and
performs genuine process injection, cross-process memory access, and (with
elevated privileges) system-level harness steps. It does not contain or
neutralize what it runs — isolation is entirely on you, the operator. Before
you detonate anything:

- Use a **dedicated VM or sandbox host** — never your primary workstation,
  never a machine with credentials, personal data, or access to anything
  else you care about.
- Keep it **network-isolated** (host-only/internal network, or fully
  air-gapped) unless you specifically intend to observe C2/exfil behavior in
  a controlled way — real samples will try to phone home.
- **Snapshot the VM before every run and revert immediately after** —
  detonated malware can persist (services, scheduled tasks, registry run
  keys) beyond the SandTrap process's own lifetime.
- Assume the host is **burned after a detonation** until reverted. Don't
  reuse a post-detonation snapshot as a "clean" baseline.

This is a research/analysis tool for security professionals, malware
analysts, and students studying dynamic analysis. You are responsible for
how you use it and for complying with the law and any relevant policies in
your environment.

## Contributors

- **Dr. Ashu Sharma**

## Attribution

The API-hooking engine (`capemon.dll` / `analyzer.py` / the bundled YARA
ruleset) is the real, unmodified **[CAPEv2](https://github.com/kevoreilly/CAPEv2)**
project, GPL-3.0 licensed. See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)
for full details. SandTrap's own orchestration code is MIT licensed — see
[`LICENSE`](LICENSE).
