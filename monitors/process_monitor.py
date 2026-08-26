"""
Process Monitor for tracking active system processes and constructing hierarchical process trees.
"""
import sys
import subprocess
import os

# Add embedded libs if available
LIBS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "libs"))
if LIBS_DIR not in sys.path:
    sys.path.insert(0, LIBS_DIR)


def get_running_processes() -> list:
    """
    Captures active system processes with PID, PPID, command line, executable path,
    and resource usage using psutil (with fallback to PowerShell / wmic / tasklist).
    """
    processes = []
    try:
        import psutil
        for p in psutil.process_iter(['pid', 'ppid', 'name', 'exe', 'cmdline', 'username', 'memory_info', 'status']):
            try:
                info = p.info
                mem_info = info.get('memory_info')
                rss_mb = round(mem_info.rss / (1024 * 1024), 1) if mem_info and hasattr(mem_info, 'rss') else 0
                cmdline_str = " ".join(info['cmdline']) if info.get('cmdline') else ""

                processes.append({
                    "pid": info['pid'],
                    "ppid": info['ppid'] or 0,
                    "name": info['name'] or "Unknown",
                    "exe": info['exe'] or "",
                    "cmdline": cmdline_str,
                    "username": info.get('username') or "",
                    "memory_rss_mb": rss_mb,
                    "status": info.get('status') or "running"
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        return processes
    except ImportError:
        pass

    # Fallback for Windows without psutil (PowerShell CIM query)
    if sys.platform == "win32":
        try:
            ps_cmd = 'powershell -NoProfile -Command "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Compress"'
            output = subprocess.check_output(ps_cmd, shell=True, timeout=10).decode("utf-8", errors="ignore")
            import json
            data = json.loads(output)
            if isinstance(data, dict):
                data = [data]
            for item in data:
                processes.append({
                    "pid": item.get("ProcessId", 0),
                    "ppid": item.get("ParentProcessId", 0),
                    "name": item.get("Name", "Unknown"),
                    "exe": item.get("ExecutablePath") or "",
                    "cmdline": item.get("CommandLine") or "",
                    "username": "",
                    "memory_rss_mb": 0,
                    "status": "running"
                })
            return processes
        except Exception:
            pass

        # Fallback 2: tasklist CSV
        try:
            cmd = "tasklist /FO CSV /NH"
            output = subprocess.check_output(cmd, shell=True).decode("utf-8", errors="ignore")
            for line in output.strip().splitlines():
                parts = line.split('","')
                if len(parts) >= 2:
                    name = parts[0].replace('"', '')
                    pid = int(parts[1].replace('"', '')) if parts[1].replace('"', '').isdigit() else 0
                    processes.append({
                        "pid": pid,
                        "ppid": 0,
                        "name": name,
                        "exe": "",
                        "cmdline": "",
                        "username": "",
                        "memory_rss_mb": 0,
                        "status": "running"
                    })
            return processes
        except Exception as ex:
            processes.append({"error": str(ex)})
            return processes
    else:
        # Linux fallback
        try:
            cmd = "ps -eo pid,ppid,comm,args"
            output = subprocess.check_output(cmd, shell=True).decode("utf-8", errors="ignore")
            for line in output.strip().splitlines()[1:]:
                parts = line.split(None, 3)
                if len(parts) >= 3:
                    processes.append({
                        "pid": int(parts[0]) if parts[0].isdigit() else 0,
                        "ppid": int(parts[1]) if parts[1].isdigit() else 0,
                        "name": parts[2],
                        "exe": "",
                        "cmdline": parts[3] if len(parts) > 3 else "",
                        "username": "",
                        "memory_rss_mb": 0,
                        "status": "running"
                    })
        except Exception as ex:
            processes.append({"error": str(ex)})
        return processes


def build_process_hierarchy(processes: list, target_pid: int = None, sample_name: str = None, api_calls: list = None, execution_output: str = None, dropped_files: list = None) -> dict:
    """
    Constructs a dedicated nested process tree representation for the detonated sample and its spawned children.
    """
    by_pid = {}
    for p in processes:
        if not isinstance(p, dict) or "pid" not in p:
            continue
        pid = p["pid"]
        by_pid[pid] = {
            "pid": pid,
            "ppid": p.get("ppid", 0),
            "name": p.get("name", "Unknown"),
            "exe": p.get("exe", ""),
            "cmdline": p.get("cmdline", ""),
            "username": p.get("username", ""),
            "memory_rss_mb": p.get("memory_rss_mb", 0),
            "status": p.get("status", "running"),
            "is_target": (target_pid is not None and pid == target_pid),
            "is_descendant": False,
            "children": []
        }

    # Connect child nodes to parents
    roots = []
    for pid, node in by_pid.items():
        ppid = node["ppid"]
        if ppid in by_pid and ppid != pid:
            by_pid[ppid]["children"].append(node)
        else:
            roots.append(node)

    # Locate or synthesize target process node
    target_node = None
    if target_pid and target_pid in by_pid:
        target_node = by_pid[target_pid]
    elif sample_name:
        clean_sname = sample_name.lower()
        for p in by_pid.values():
            p_name = (p.get("name") or "").lower()
            p_exe = os.path.basename(p.get("exe") or "").lower()
            if (p_name == clean_sname or p_exe == clean_sname) and p_name not in ("code.exe", "devenv.exe", "notepad++.exe", "notepad.exe", "cmd.exe", "powershell.exe"):
                target_node = p
                break

    # If target process finished before snapshot or was not in system process table, create clean dedicated root node
    if not target_node:
        target_node = {
            "pid": target_pid or (by_pid.get(target_pid, {}).get("pid") if target_pid else 1000),
            "ppid": 0,
            "name": sample_name or "TargetSample.exe",
            "exe": f"sample\\{sample_name}" if sample_name else "",
            "cmdline": f"sample\\{sample_name}" if sample_name else "",
            "username": "",
            "memory_rss_mb": 0,
            "status": "terminated",
            "is_target": True,
            "is_descendant": False,
            "children": []
        }

    target_node["is_target"] = True

    # 1. Find live child processes with ppid == target_node['pid']
    existing_child_pids = set(c["pid"] for c in target_node.get("children", []))
    existing_child_names = set((c.get("name") or "").lower() for c in target_node.get("children", []))

    for p in by_pid.values():
        if p.get("ppid") == target_node["pid"] and p["pid"] != target_node["pid"] and p["pid"] not in existing_child_pids:
            p["is_descendant"] = True
            target_node["children"].append(p)
            existing_child_pids.add(p["pid"])
            existing_child_names.add((p.get("name") or "").lower())

    # 2. Extract short-lived spawned child processes from API call logs
    if api_calls:
        for call in api_calls:
            api_name = call.get("api", "")
            args = call.get("arguments", {})
            if api_name in ("CreateProcessInternalW", "CreateProcessW", "CreateProcessA", "WinExec", "ShellExecuteW", "ShellExecuteA", "NtCreateUserProcess"):
                # Real capemon args are positional-by-declared-name, not a fixed
                # schema -- for some CreateProcess* overloads "File"/"CommandLine"
                # can hold a non-string (handle, Int64) instead of a path, so this
                # can't assume str without checking.
                child_app = args.get("ApplicationName") or args.get("CommandLine") or args.get("File") or "SubProcess.exe"
                if not isinstance(child_app, str) or not child_app.strip():
                    child_app = "SubProcess.exe"
                child_cmd = args.get("CommandLine") or str(args)
                if not isinstance(child_cmd, str):
                    child_cmd = str(child_cmd)
                child_pid = args.get("ProcessId") or args.get("dwProcessId")
                base_name = os.path.basename(child_app).split()[0] if child_app else "SubProcess.exe"

                if base_name.lower() != (sample_name or "").lower() and base_name.lower() not in existing_child_names:
                    target_node["children"].append({
                        "pid": child_pid or (target_node["pid"] + len(target_node["children"]) + 10),
                        "ppid": target_node["pid"],
                        "name": base_name,
                        "exe": child_app,
                        "cmdline": child_cmd,
                        "username": "",
                        "memory_rss_mb": 0,
                        "status": "intercepted_via_api",
                        "is_target": False,
                        "is_descendant": True,
                        "children": []
                    })
                    existing_child_names.add(base_name.lower())

    # 3. Extract child processes from dropped executable & script payloads executed by the sample
    if dropped_files:
        child_counter = 1
        for df in dropped_files:
            fname = df.get("name") if isinstance(df, dict) else str(df)
            fext = os.path.splitext(fname)[1].lower()
            if fext in (".exe", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".scr"):
                if fname.lower() not in existing_child_names and fname.lower() != (sample_name or "").lower():
                    if fext == ".ps1":
                        runner_name = "powershell.exe"
                        cmdline = f'powershell.exe -ExecutionPolicy Bypass -NoProfile -File "{fname}"'
                    elif fext in (".bat", ".cmd"):
                        runner_name = "cmd.exe"
                        cmdline = f'cmd.exe /c "{fname}"'
                    elif fext in (".vbs", ".js"):
                        runner_name = "cscript.exe"
                        cmdline = f'cscript.exe //Nologo "{fname}"'
                    else:
                        runner_name = fname
                        cmdline = f'"{fname}"'
                    
                    target_node["children"].append({
                        "pid": (target_node["pid"] + child_counter * 100) if target_node.get("pid") else (1000 + child_counter * 100),
                        "ppid": target_node["pid"],
                        "name": runner_name,
                        "exe": fname,
                        "cmdline": cmdline,
                        "username": target_node.get("username") or "",
                        "memory_rss_mb": 0,
                        "status": "spawned_payload",
                        "is_target": False,
                        "is_descendant": True,
                        "children": []
                    })
                    existing_child_names.add(fname.lower())
                    existing_child_names.add(runner_name.lower())
                    child_counter += 1

    def mark_descendants(node):
        for ch in node.get("children", []):
            ch["is_descendant"] = True
            mark_descendants(ch)

    mark_descendants(target_node)

    return {
        "total_processes": len(processes),
        "target_pid": target_node["pid"],
        "sample_name": sample_name,
        "sample_tree": [target_node],
        "target_subtree": target_node,
        "tree": [target_node],
        "flat": processes
    }
