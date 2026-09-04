"""
REST API HTTP Server & Cuckoo-Style Dashboard Server for Dynamic Agent.
"""
import os
import sys
import time
import json
import shlex
import threading
import subprocess
import http.server
import socketserver
import urllib.parse
import shutil
import base64
import hashlib
import mimetypes
from config import BASE_DIR, LOG_DIR, WORKSPACE_DIR, REPORTS_DIR
from utils.logger import logger
from utils.system_info import get_system_summary
from monitors.process_monitor import get_running_processes, build_process_hierarchy
from monitors.file_monitor import get_workspace_files
from monitors.network_monitor import get_active_connections

SAMPLES_DIR = os.path.join(BASE_DIR, "samples")
STATIC_DIR = os.path.join(BASE_DIR, "static")

def run_clean(preserve_sample: str = None):
    """
    Executes clean.bat and resets logs, temporary workspace, and reports directories.
    Preserves specified sample binary if provided.
    """
    # clean.bat unconditionally wipes samples\*.* -- it has no concept of
    # preserve_sample, so the sample we're about to (re-)detonate would get
    # deleted out from under itself. Stash its bytes first and restore them
    # after clean.bat + the directory reset below have both run.
    preserved_bytes = None
    if preserve_sample:
        preserve_path = os.path.join(SAMPLES_DIR, preserve_sample)
        if os.path.isfile(preserve_path):
            try:
                with open(preserve_path, "rb") as pf:
                    preserved_bytes = pf.read()
            except Exception as ex:
                logger.warning(f"Could not back up sample {preserve_sample} before clean: {ex}")

    clean_bat = os.path.join(BASE_DIR, "clean.bat")
    if os.path.exists(clean_bat):
        try:
            logger.info("Executing clean.bat prior to detonation...")
            subprocess.run(["cmd.exe", "/c", clean_bat], cwd=BASE_DIR, capture_output=True, timeout=15)
        except Exception as ex:
            logger.warning(f"Error running clean.bat: {ex}")

    # Direct cleanup safety reset
    for d in [LOG_DIR, WORKSPACE_DIR, REPORTS_DIR]:
        if os.path.exists(d):
            for item in os.listdir(d):
                p = os.path.join(d, item)
                try:
                    if os.path.isfile(p):
                        os.remove(p)
                    elif os.path.isdir(p):
                        shutil.rmtree(p, ignore_errors=True)
                except Exception:
                    pass
        os.makedirs(d, exist_ok=True)

    if os.path.exists(SAMPLES_DIR):
        for item in os.listdir(SAMPLES_DIR):
            if preserve_sample and item.lower() == preserve_sample.lower():
                continue
            # Remove legacy non-executable files or non-preserved samples
            p = os.path.join(SAMPLES_DIR, item)
            try:
                if os.path.isfile(p):
                    os.remove(p)
                elif os.path.isdir(p):
                    shutil.rmtree(p, ignore_errors=True)
            except Exception:
                pass
    os.makedirs(SAMPLES_DIR, exist_ok=True)

    if preserved_bytes is not None:
        try:
            with open(os.path.join(SAMPLES_DIR, preserve_sample), "wb") as pf:
                pf.write(preserved_bytes)
        except Exception as ex:
            logger.warning(f"Could not restore preserved sample {preserve_sample} after clean: {ex}")

def calculate_hashes(fpath: str) -> dict:
    if not fpath or not os.path.exists(fpath) or os.path.isdir(fpath):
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

agent_state = {
    "status": "init",
    "description": "Agent initialized and idle."
}

class AgentHTTPRequestHandler(http.server.SimpleHTTPRequestHandler):
    server_version = "DynamicAgentSandbox/1.0"

    def log_message(self, format, *args):
        # Filter out noisy internal health checks and dashboard polling
        if len(args) > 0:
            first_arg = str(args[0])
            if any(p in first_arg for p in ("/status", "/dashboard", "/api/reports", "/favicon.ico")):
                return
        logger.debug(f"HTTP: {format % args}")

    def _send_json(self, data: dict, status_code: int = 200):
        try:
            body = json.dumps(data).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            pass
        except Exception as ex:
            logger.debug(f"Error sending JSON response: {ex}")

    def _send_file(self, file_path: str, content_type: str = "text/html; charset=utf-8"):
        try:
            if not os.path.exists(file_path):
                self._send_json({"error": "File not found"}, 404)
                return
            with open(file_path, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            pass
        except Exception as ex:
            logger.debug(f"Error sending file response: {ex}")

    def _parse_body(self) -> dict:
        content_length = int(self.headers.get("Content-Length", 0))
        if content_length > 0:
            raw_body = self.rfile.read(content_length).decode("utf-8", errors="ignore")
            try:
                return json.loads(raw_body)
            except Exception:
                parsed = urllib.parse.parse_qs(raw_body)
                return {k: v[0] if v else "" for k, v in parsed.items()}
        return {}

    def do_GET(self):
        url_parts = urllib.parse.urlparse(self.path)
        path = url_parts.path
        query = urllib.parse.parse_qs(url_parts.query)

        # 1. Dashboard Web UI
        if path in ["/", "/dashboard", "/index.html"]:
            dash_file = os.path.join(STATIC_DIR, "dashboard.html")
            self._send_file(dash_file, "text/html; charset=utf-8")
            return

        # 2. API: List all available reports in reports/ and samples/
        elif path == "/api/reports":
            reports_list = []
            seen_identifiers = set()

            # First scan reports/ for <md5>.json
            invalid_suffixes = (".log", ".dmp", ".json", ".txt", "_api.log", "_api_calls.json")
            if os.path.exists(REPORTS_DIR):
                for f in os.listdir(REPORTS_DIR):
                    if f.endswith(".json"):
                        fpath = os.path.join(REPORTS_DIR, f)
                        try:
                            with open(fpath, "r", encoding="utf-8") as rf:
                                rdata = json.load(rf)
                            sample_name = rdata.get("sample", f.replace(".json", ""))
                            if any(sample_name.endswith(sfx) for sfx in invalid_suffixes) or "_api.log" in sample_name or "detonator_memory" in sample_name:
                                continue
                            md5_val = rdata.get("md5", f.replace(".json", ""))
                            mtime = os.path.getmtime(fpath)
                            ident = md5_val if md5_val != "--" else sample_name
                            if ident in seen_identifiers:
                                continue
                            seen_identifiers.add(ident)
                            seen_identifiers.add(sample_name)
                            reports_list.append({
                                "sample": sample_name,
                                "md5": md5_val,
                                "report_file": f,
                                "report_path": f"reports/{f}",
                                "modified": mtime
                            })
                        except Exception:
                            pass

            # Also scan samples/ for legacy *_analysis_report.json
            if os.path.exists(SAMPLES_DIR):
                for f in os.listdir(SAMPLES_DIR):
                    if f.endswith("_analysis_report.json"):
                        sample_name = f.replace("_analysis_report.json", "")
                        if any(sample_name.endswith(sfx) for sfx in invalid_suffixes) or "_api.log" in sample_name or "detonator_memory" in sample_name:
                            continue
                        if sample_name not in seen_identifiers:
                            fpath = os.path.join(SAMPLES_DIR, f)
                            mtime = os.path.getmtime(fpath)
                            reports_list.append({
                                "sample": sample_name,
                                "md5": "--",
                                "report_file": f,
                                "report_path": f"samples/{f}",
                                "modified": mtime
                            })
            reports_list.sort(key=lambda x: x["modified"], reverse=True)
            self._send_json({"reports": reports_list})
            return

        # 3. API: Get complete report details & API logs
        elif path == "/api/report":
            sample_name = query.get("sample", [""])[0]
            md5_query = query.get("md5", [""])[0]
            lookup_key = md5_query or sample_name

            if not lookup_key:
                self._send_json({"error": "Missing sample or md5 parameter"}, 400)
                return

            report_file = None
            candidate_paths = [
                os.path.join(REPORTS_DIR, f"{lookup_key}.json"),
                os.path.join(REPORTS_DIR, f"{sample_name}.json") if sample_name else "",
                os.path.join(SAMPLES_DIR, f"{lookup_key}_analysis_report.json"),
                os.path.join(SAMPLES_DIR, f"{sample_name}_analysis_report.json") if sample_name else "",
            ]

            for cp in candidate_paths:
                if cp and os.path.exists(cp):
                    report_file = cp
                    break

            if not report_file:
                # Search all reports in reports/ by matching sample name inside JSON
                if os.path.exists(REPORTS_DIR):
                    for f in os.listdir(REPORTS_DIR):
                        if f.endswith(".json"):
                            cp = os.path.join(REPORTS_DIR, f)
                            try:
                                with open(cp, "r", encoding="utf-8") as rf:
                                    rd = json.load(rf)
                                if rd.get("sample") == sample_name or rd.get("md5") == lookup_key:
                                    report_file = cp
                                    break
                            except Exception:
                                pass

            if not report_file or not os.path.exists(report_file):
                self._send_json({"error": f"Report not found for identifier: {lookup_key}"}, 404)
                return

            try:
                with open(report_file, "r", encoding="utf-8") as rf:
                    report_data = json.load(rf)
                
                # Fetch API calls from local logs or samples
                api_calls = []
                api_file = os.path.join(LOG_DIR, "api_calls.json")
                sample_api_file = os.path.join(SAMPLES_DIR, f"{sample_name}_api_calls.json")
                
                if os.path.exists(sample_api_file):
                    with open(sample_api_file, "r", encoding="utf-8") as af:
                        api_calls = json.load(af).get("api_calls", [])
                elif os.path.exists(api_file):
                    with open(api_file, "r", encoding="utf-8") as af:
                        api_calls = json.load(af).get("api_calls", [])

                # Fetch network snapshot & enrich with VirusTotal search URLs.
                # Prefer what was actually saved with the report: by the time a
                # report is being VIEWED, the sample isn't running anymore, so a
                # fresh live netstat query is just this machine's current unrelated
                # traffic, not what the sample did. Only fall back to a live query
                # (scoped to the report's own PIDs where possible) if nothing was
                # ever saved for this report.
                network_data = report_data.get("network", [])
                if not network_data:
                    net_file = os.path.join(LOG_DIR, "network_connections.json")
                    if os.path.exists(net_file):
                        with open(net_file, "r", encoding="utf-8") as nf:
                            network_data = json.load(nf).get("connections", [])
                    else:
                        pid_filter = [p for p in ([report_data.get("target_pid")] + report_data.get("injected_pids", [])) if p]
                        network_data = get_active_connections(pid_filter=pid_filter or None)

                for conn in network_data:
                    foreign = str(conn.get("foreign_address", "")).strip()
                    ip = foreign.split(":")[0] if ":" in foreign else foreign
                    if ip and ip not in ["*", "0.0.0.0", "127.0.0.1", "::", "localhost", "--", ""]:
                        conn["vt_url"] = f"https://www.virustotal.com/gui/search/{ip}"
                    else:
                        conn["vt_url"] = ""

                # Ensure dropped_artifacts have MD5 and VirusTotal search links
                dropped_list = report_data.get("dropped_artifacts", [])
                if not dropped_list and report_data.get("drop_files"):
                    ws = report_data.get("workspace", "")
                    for fname in report_data.get("drop_files", []):
                        fpath = os.path.join(ws, "drop", fname) if ws else ""
                        h = calculate_hashes(fpath) if fpath and os.path.exists(fpath) else {"md5": "--", "sha256": "--", "size": 0, "vt_url": "#"}
                        dropped_list.append({
                            "name": fname,
                            "size": h["size"],
                            "md5": h["md5"],
                            "sha256": h["sha256"],
                            "vt_url": f"https://www.virustotal.com/gui/search/{h['md5']}" if h['md5'] != '--' else f"https://www.virustotal.com/gui/search/{fname}",
                            "path": fpath
                        })
                    report_data["dropped_artifacts"] = dropped_list

                # Fetch process snapshot
                proc_data = []
                proc_file = os.path.join(LOG_DIR, "processes_snapshot.json")
                if os.path.exists(proc_file):
                    with open(proc_file, "r", encoding="utf-8") as pf:
                        proc_data = json.load(pf).get("processes", [])
                else:
                    proc_data = get_running_processes()

                # Fetch memory metrics
                memory_data = {}
                mem_file = os.path.join(WORKSPACE_DIR, "memory", "memory_metrics.json")
                if os.path.exists(mem_file):
                    with open(mem_file, "r", encoding="utf-8") as mf:
                        memory_data = json.load(mf)

                # Build process tree if not already in report
                raw_proc_list = proc_data or report_data.get("processes", [])
                t_pid = report_data.get("target_pid") or report_data.get("execution_api_response", {}).get("pid") or report_data.get("monitors", {}).get("execution_response", {}).get("pid")
                t_sample = sample_name or report_data.get("sample", lookup_key)
                dropped_arts = report_data.get("dropped_artifacts") or report_data.get("drop_files", [])
                exec_stdout = report_data.get("execution_api_response", {}).get("stdout", "")
                t_apis = api_calls or report_data.get("api_calls", [])
                proc_tree = build_process_hierarchy(raw_proc_list, t_pid, t_sample, t_apis, execution_output=exec_stdout, dropped_files=dropped_arts)

                self._send_json({
                    "sample": sample_name or report_data.get("sample", lookup_key),
                    "md5": report_data.get("md5", lookup_key),
                    "report": report_data,
                    "api_calls": api_calls or report_data.get("api_calls", []),
                    "network": network_data or report_data.get("network", []),
                    "processes": raw_proc_list,
                    "process_tree": proc_tree or {},
                    "memory": memory_data or report_data.get("memory", {}),
                    "memory_strings": report_data.get("memory_strings", memory_data.get("memory_strings", {}))
                })
            except Exception as ex:
                self._send_json({"error": f"Failed reading report: {ex}"}, 500)
            return

        # 4. API: Serve Screenshot Images
        elif path == "/api/shot":
            sample_name = query.get("sample", [""])[0]
            shot_name = query.get("name", [""])[0]
            
            # Look in workspace/shots, samples, or C:\*\shots
            img_path = None
            candidate_paths = [
                os.path.join(WORKSPACE_DIR, "shots", shot_name),
                os.path.join(SAMPLES_DIR, shot_name)
            ]
            
            # Check last report workspace
            if sample_name:
                rep_files = [
                    os.path.join(REPORTS_DIR, f"{sample_name}.json"),
                    os.path.join(SAMPLES_DIR, f"{sample_name}_analysis_report.json")
                ]
                for rf_path in rep_files:
                    if os.path.exists(rf_path):
                        try:
                            with open(rf_path, "r", encoding="utf-8") as rf:
                                rep = json.load(rf)
                                ws = rep.get("workspace", "")
                                if ws:
                                    candidate_paths.append(os.path.join(ws, "shots", shot_name))
                        except Exception:
                            pass

            for cp in candidate_paths:
                if os.path.exists(cp):
                    img_path = cp
                    break

            if img_path:
                # CAPE's native Screenshots module saves .jpg, detonator.py's own
                # pre/post capture saves .png (or, if Pillow isn't installed, a
                # raw .bmp under a ".png" name -- see requirements.txt) -- guessing
                # from the real extension instead of a two-way png/bmp guess is what
                # actually serves .jpg correctly instead of mislabeling it image/bmp.
                mime, _ = mimetypes.guess_type(img_path)
                self._send_file(img_path, mime or "application/octet-stream")
            else:
                self._send_json({"error": "Screenshot not found"}, 404)
            return

        # 5. API: Serve Memory Dump Files (.dmp)
        elif path == "/api/dump":
            sample_name = query.get("sample", [""])[0]
            dump_name = query.get("name", [""])[0]
            if not dump_name:
                self._send_json({"error": "Missing name parameter"}, 400)
                return

            dmp_path = None
            candidate_paths = [
                os.path.join(WORKSPACE_DIR, "memory", dump_name),
                os.path.join(SAMPLES_DIR, dump_name),
            ]

            if sample_name:
                rep_files = [
                    os.path.join(REPORTS_DIR, f"{sample_name}.json"),
                    os.path.join(SAMPLES_DIR, f"{sample_name}_analysis_report.json")
                ]
                for rf_path in rep_files:
                    if os.path.exists(rf_path):
                        try:
                            with open(rf_path, "r", encoding="utf-8") as rf:
                                rep = json.load(rf)
                                ws = rep.get("workspace", "")
                                if ws:
                                    candidate_paths.append(os.path.join(ws, "memory", dump_name))
                        except Exception:
                            pass

            for cp in candidate_paths:
                if cp and os.path.exists(cp):
                    dmp_path = cp
                    break

            if dmp_path:
                self._send_file(dmp_path, "application/octet-stream")
            else:
                self._send_json({"error": "Memory dump file not found"}, 404)
            return

        # 6. API: Serve Categorized Memory Strings
        elif path == "/api/memory_strings":
            sample_name = query.get("sample", [""])[0]
            md5_query = query.get("md5", [""])[0]
            lookup = md5_query or sample_name
            
            data_result = {}
            candidate_files = [
                os.path.join(REPORTS_DIR, f"{lookup}.json") if lookup else "",
                os.path.join(WORKSPACE_DIR, "memory", "memory_strings.json"),
                os.path.join(SAMPLES_DIR, f"{sample_name}_analysis_report.json") if sample_name else ""
            ]
            for cf in candidate_files:
                if cf and os.path.exists(cf):
                    try:
                        with open(cf, "r", encoding="utf-8") as rf:
                            loaded = json.load(rf)
                            if "memory_strings" in loaded:
                                data_result = loaded["memory_strings"]
                                break
                            elif "iocs" in loaded and "filesystem_paths" in loaded:
                                data_result = loaded
                                break
                    except Exception:
                        pass
            
            self._send_json({"memory_strings": data_result})
            return

        # Standard Monitoring Endpoints
        elif path == "/status":
            self._send_json({"status": agent_state["status"], "description": agent_state["description"]})
        elif path == "/system":
            self._send_json(get_system_summary())
        elif path == "/processes":
            procs = get_running_processes()
            self._send_json({"processes": procs, "process_tree": build_process_hierarchy(procs)})
        elif path == "/files":
            self._send_json({"workspace_files": get_workspace_files()})
        elif path == "/network":
            pids_param = query.get("pids", [""])[0]
            pid_filter = [p for p in pids_param.split(",") if p.strip().isdigit()] if pids_param else None
            self._send_json({"connections": get_active_connections(pid_filter=pid_filter)})
        elif path == "/logs":
            self._send_json({"logs": logger.get_logs()})

        # API Log: raw api.log text from BSON stream dump
        elif path == "/api/apilog":
            sample_name = query.get("sample", [""])[0]
            md5_query = query.get("md5", [""])[0]
            lookup = md5_query or sample_name

            content = ""
            candidate_logs = [
                os.path.join(LOG_DIR, "api.log"),
                os.path.join(SAMPLES_DIR, f"{sample_name}_api.log") if sample_name else "",
                os.path.join(WORKSPACE_DIR, "logs", "api.log"),
            ]

            for cl in candidate_logs:
                if cl and os.path.exists(cl):
                    try:
                        with open(cl, "r", encoding="utf-8", errors="replace") as f:
                            content = f.read()
                            if content.strip():
                                break
                    except Exception:
                        pass

            # If still empty, format dynamically from reports/<md5>.json or logs/api_calls.json
            if not content.strip():
                try:
                    from detonator import format_api_log
                    api_calls = []
                    t_sample = sample_name or "TargetSample.exe"
                    t_pid = 1000

                    # Check reports/
                    rep_files = [
                        os.path.join(REPORTS_DIR, f"{lookup}.json") if lookup else "",
                        os.path.join(SAMPLES_DIR, f"{sample_name}_analysis_report.json") if sample_name else "",
                        os.path.join(LOG_DIR, "api_calls.json")
                    ]
                    for rf in rep_files:
                        if rf and os.path.exists(rf):
                            try:
                                with open(rf, "r", encoding="utf-8") as jf:
                                    jdata = json.load(jf)
                                    api_calls = jdata.get("api_calls", jdata.get("report", {}).get("api_calls", []))
                                    t_sample = jdata.get("sample", t_sample)
                                    t_pid = jdata.get("target_pid", t_pid)
                                    if api_calls:
                                        break
                            except Exception:
                                pass

                    if api_calls:
                        content = format_api_log(t_sample, t_pid, api_calls)
                except Exception:
                    pass

            if content.strip():
                self._send_json({"content": content, "lines": len(content.splitlines()), "size": len(content)})
            else:
                self._send_json({"content": "", "lines": 0, "size": 0, "info": "No API calls recorded yet. Run a sample detonation to generate the stream log."})

        # API Log: structured JSON from latest api_calls.json
        elif path == "/api/apilog/json":
            sample_name = query.get("sample", [""])[0]
            md5_query = query.get("md5", [""])[0]
            lookup = md5_query or sample_name

            api_calls = []
            candidate_jsons = [
                os.path.join(SAMPLES_DIR, f"{sample_name}_api_calls.json") if sample_name else "",
                os.path.join(LOG_DIR, "api_calls.json"),
                os.path.join(REPORTS_DIR, f"{lookup}.json") if lookup else "",
                os.path.join(SAMPLES_DIR, f"{sample_name}_analysis_report.json") if sample_name else ""
            ]

            for cj in candidate_jsons:
                if cj and os.path.exists(cj):
                    try:
                        with open(cj, "r", encoding="utf-8") as f:
                            jdata = json.load(f)
                            api_calls = jdata.get("api_calls", jdata.get("report", {}).get("api_calls", []))
                            if api_calls:
                                break
                    except Exception:
                        pass

            self._send_json({"api_calls": api_calls, "total_api_calls": len(api_calls)})

        else:
            self._send_json({"error": "Route not found"}, 404)


    def do_POST(self):
        url_parts = urllib.parse.urlparse(self.path)
        path = url_parts.path
        data = self._parse_body()

        if path == "/status":
            agent_state["status"] = data.get("status", "complete")
            agent_state["description"] = data.get("description", "Status updated")
            self._send_json({"message": "Status updated", "status": agent_state["status"]})

        elif path == "/execute":
            command = data.get("command")
            dump_dir = data.get("dump_dir", "")
            if not command:
                self._send_json({"error": "No command provided"}, 400)
                return

            try:
                args = shlex.split(command, posix=False)
                proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                
                # Capture live memory snapshot while target process is actively running
                if dump_dir and os.path.exists(dump_dir) and proc.pid:
                    def dump_worker():
                        time.sleep(0.1)
                        try:
                            from detonator import dump_process_memory
                            dump_process_memory(proc.pid, os.path.join(dump_dir, f"process_{proc.pid}.dmp"))
                        except Exception:
                            pass
                    threading.Thread(target=dump_worker, daemon=True).start()

                stdout, stderr = proc.communicate(timeout=30)
                agent_state["status"] = "complete"
                agent_state["description"] = f"Executed {command}"
                self._send_json({
                    "message": "Command executed",
                    "pid": proc.pid,
                    "returncode": proc.returncode,
                    "stdout": stdout.decode("utf-8", errors="ignore"),
                    "stderr": stderr.decode("utf-8", errors="ignore")
                })
            except Exception as ex:
                agent_state["status"] = "failed"
                agent_state["description"] = str(ex)
                self._send_json({"error": f"Execution failed: {ex}"}, 500)

        elif path == "/api/detonate":
            sample = data.get("sample", "MultiDropSample.exe")
            try:
                # Always execute clean.bat first before detonation
                logger.info(f"Running clean.bat prior to detonating sample: {sample}...")
                run_clean(preserve_sample=sample)
                from detonator import detonate_sample
                result = detonate_sample(sample)
                self._send_json({"message": "Detonation complete", "result": result})
            except Exception as ex:
                self._send_json({"error": f"Detonation failed: {ex}"}, 500)

        elif path == "/api/clean":
            try:
                run_clean()
                self._send_json({"message": "Clean completed successfully"})
            except Exception as ex:
                self._send_json({"error": f"Clean failed: {ex}"}, 500)

        elif path == "/api/upload_and_detonate":
            filename = data.get("filename", "")
            base64_content = data.get("content_b64", "")
            auto_clean = data.get("clean", True)

            if not filename or not base64_content:
                self._send_json({"error": "Missing filename or content_b64"}, 400)
                return

            try:
                # 1. Clean previous environment if requested
                if auto_clean:
                    logger.info(f"Auto-cleaning environment before detonating {filename}...")
                    run_clean()

                # 2. Save uploaded binary into samples/
                os.makedirs(SAMPLES_DIR, exist_ok=True)
                sample_path = os.path.join(SAMPLES_DIR, filename)
                file_bytes = base64.b64decode(base64_content)
                with open(sample_path, "wb") as f:
                    f.write(file_bytes)
                logger.info(f"Uploaded new sample: {sample_path} ({len(file_bytes)} bytes)")

                # 3. Trigger detonation
                from detonator import detonate_sample
                result = detonate_sample(filename)
                self._send_json({
                    "message": "Upload and detonation complete",
                    "sample": filename,
                    "result": result
                })
            except Exception as ex:
                logger.error(f"Upload and Detonation failed: {ex}")
                self._send_json({"error": f"Upload and Detonation failed: {ex}"}, 500)

        else:
            self._send_json({"error": "Route not found"}, 404)

class ThreadedHTTPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True

def start_server(host: str = "0.0.0.0", port: int = 8000):
    server = ThreadedHTTPServer((host, port), AgentHTTPRequestHandler)
    logger.info(f"Starting Dynamic Agent Dashboard Server on http://{host}:{port}/dashboard")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Stopping Dynamic Agent Server...")
        server.shutdown()

if __name__ == "__main__":
    start_server("127.0.0.1", 8000)
