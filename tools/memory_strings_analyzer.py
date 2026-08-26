"""
Memory Dump Strings Extractor & Categorizer for Dynamic Agent.
Uses tools/strings64.exe and tools/script_static_analysis.py to extract and categorize
strings (IOCs, DLLs, File Paths, Registry, Commands, Win32 APIs) from process memory dumps.
"""

import os
import re
import sys
import subprocess

# Ensure tools directory is in sys.path for script_static_analysis imports
TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

try:
    from script_static_analysis import extract_iocs, defuse_ioc
except ImportError:
    def defuse_ioc(t):
        return t.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")
    def extract_iocs(content):
        urls = re.findall(r'(?:https?|ftp)://[\w\-\.\/]+', content, re.I)
        ips = re.findall(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', content)
        return {"urls": [defuse_ioc(u) for u in set(urls)], "ips": [defuse_ioc(i) for i in set(ips)], "domains": []}

STRINGS64_EXE = os.path.join(TOOLS_DIR, "strings64.exe")

def extract_raw_strings_python_fallback(file_path: str, min_len: int = 4) -> list:
    """Fallback pure-Python ASCII & UTF-16LE string extractor for memory dump files."""
    strings = []
    if not os.path.exists(file_path):
        return strings
    try:
        with open(file_path, "rb") as f:
            data = f.read()
        
        # ASCII strings
        ascii_re = re.compile(rb'[\x20-\x7E]{' + str(min_len).encode() + rb',}')
        for m in ascii_re.finditer(data):
            try:
                s = m.group().decode('ascii', errors='ignore').strip()
                if len(s) >= min_len:
                    strings.append(s)
            except Exception:
                pass
        
        # UTF-16LE strings
        utf16_re = re.compile(rb'(?:[\x20-\x7E]\x00){' + str(min_len).encode() + rb',}')
        for m in utf16_re.finditer(data):
            try:
                s = m.group().decode('utf-16le', errors='ignore').strip()
                if len(s) >= min_len:
                    strings.append(s)
            except Exception:
                pass
    except Exception:
        pass
    return strings

def extract_strings_from_dmp(dmp_path: str, min_len: int = 4) -> list:
    """Runs strings64.exe on a .dmp file with automatic Python fallback."""
    if not os.path.exists(dmp_path):
        return []

    if os.path.exists(STRINGS64_EXE):
        try:
            cmd = [STRINGS64_EXE, "-accepteula", "-nobanner", "-n", str(min_len), os.path.abspath(dmp_path)]
            res = subprocess.run(cmd, capture_output=True, text=True, errors='replace', timeout=30)
            if res.returncode == 0 and res.stdout.strip():
                lines = [line.strip() for line in res.stdout.splitlines() if len(line.strip()) >= min_len]
                if lines:
                    return lines
        except Exception:
            pass

    return extract_raw_strings_python_fallback(dmp_path, min_len=min_len)

def categorize_memory_strings(raw_strings: list) -> dict:
    """
    Categorizes raw memory strings into structured intelligence buckets:
    - iocs (URLs, IPs, domains via script_static_analysis)
    - filesystem_paths (Windows file paths, drive letters, extensions)
    - dlls_and_modules (Loaded DLLs, executable binaries, drivers)
    - registry_keys (HKLM, HKCU, Software, System keys)
    - commands_and_scripts (Commandlines, PowerShell, Cmd, Scripts)
    - win32_apis_symbols (Nt*, Zw*, Create*, Virtual*, Reg*, Internet* functions)
    - all_strings (Deduplicated full list)
    """
    joined_text = "\n".join(raw_strings)
    iocs = extract_iocs(joined_text)

    # Patterns
    path_pattern = re.compile(r'^(?:[a-zA-Z]:\\|\\\\\?\\|\\\\[\w\.\-]+\\|\\Device\\|%[a-zA-Z_]+%\\)[^\r\n<>:\"|?*]{3,}', re.I)
    dll_pattern = re.compile(r'\b[\w\-\.]+\.(?:dll|exe|sys|drv|ocx|pyd|cpl)\b', re.I)
    reg_pattern = re.compile(r'\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKLM|HKCU|HKCR|HKU|Software\\|System\\|ControlSet\d{3}|CurrentControlSet|CurrentVersion\\)[^\r\n<>\"|?*]{2,}', re.I)
    cmd_pattern = re.compile(r'\b(?:cmd(?:\.exe)?|powershell(?:\.exe)?|cscript(?:\.exe)?|wscript(?:\.exe)?|mshta(?:\.exe)?|rundll32(?:\.exe)?|regsvr32(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?|curl(?:\.exe)?|wget(?:\.exe)?|schtasks(?:\.exe)?|net(?:\.exe)?|sc(?:\.exe)?|vssadmin(?:\.exe)?|wbadmin(?:\.exe)?)\b[^\r\n]*', re.I)
    api_pattern = re.compile(r'\b(?:Nt|Zw|Create|Open|Virtual|Write|Read|Reg|Internet|Http|Wsa|Socket|GetProcAddress|LoadLibrary|Ldr|Crypt|Rtl|ShellExecute|WinExec)[A-Za-z0-9_]{3,}\b')

    paths_found = set()
    dlls_found = set()
    regs_found = set()
    cmds_found = set()
    apis_found = set()

    for s in raw_strings:
        if path_pattern.search(s):
            paths_found.add(s)
        if dll_pattern.search(s):
            for match in dll_pattern.findall(s):
                dlls_found.add(match)
        if reg_pattern.search(s):
            regs_found.add(s)
        if cmd_pattern.search(s):
            cmds_found.add(s)
        if api_pattern.search(s):
            for match in api_pattern.findall(s):
                apis_found.add(match)

    # Unique list preserving order
    seen = set()
    unique_all = []
    for s in raw_strings:
        if s not in seen:
            seen.add(s)
            unique_all.append(s)

    return {
        "summary": {
            "total_strings_count": len(raw_strings),
            "unique_strings_count": len(unique_all),
            "iocs_count": len(iocs.get("urls", [])) + len(iocs.get("ips", [])) + len(iocs.get("domains", [])),
            "paths_count": len(paths_found),
            "dlls_count": len(dlls_found),
            "registry_count": len(regs_found),
            "commands_count": len(cmds_found),
            "apis_count": len(apis_found)
        },
        "iocs": iocs,
        "filesystem_paths": sorted(list(paths_found)),
        "dlls_and_modules": sorted(list(dlls_found)),
        "registry_keys": sorted(list(regs_found)),
        "commands_and_scripts": sorted(list(cmds_found)),
        "win32_apis_symbols": sorted(list(apis_found)),
        "all_strings": unique_all
    }

def analyze_dump_file(dmp_path: str, output_json: str = None) -> dict:
    """Full extraction and analysis pipeline for a memory dump file."""
    raw_strings = extract_strings_from_dmp(dmp_path)
    result = categorize_memory_strings(raw_strings)
    result["dump_file"] = os.path.basename(dmp_path)
    
    if output_json:
        try:
            import json
            with open(output_json, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)
        except Exception:
            pass

    return result
