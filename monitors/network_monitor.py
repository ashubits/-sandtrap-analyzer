"""
Network Connection Monitor.
"""
import subprocess
import sys

def get_active_connections(pid_filter=None) -> list:
    """
    @param pid_filter: optional iterable of PIDs (str or int). When given, only
        connections owned by one of those PIDs are returned -- e.g. the detonated
        sample's target_pid + its injected/child PIDs. Without it, this returns
        the raw system-wide netstat snapshot (every process on the host), which
        is what you want for general system monitoring but is mostly noise when
        attached to one sample's analysis report.
    """
    connections = []
    pid_filter_set = {str(p) for p in pid_filter} if pid_filter else None
    try:
        if sys.platform == "win32":
            cmd = "netstat -ano"
            output = subprocess.check_output(cmd, shell=True).decode("utf-8", errors="ignore")
            INTERNAL_AGENT_PORTS = (":8000", ":2042", ":8906")
            for line in output.strip().splitlines():
                line = line.strip()
                if line.startswith("TCP") or line.startswith("UDP"):
                    parts = line.split()
                    if len(parts) >= 4:
                        local_addr = parts[1]
                        foreign_addr = parts[2]
                        pid = parts[-1]
                        # Filter out internal agent daemon communication
                        if any(local_addr.endswith(p) or foreign_addr.endswith(p) for p in INTERNAL_AGENT_PORTS):
                            continue
                        if pid_filter_set is not None and pid not in pid_filter_set:
                            continue
                        connections.append({
                            "proto": parts[0],
                            "local_address": local_addr,
                            "foreign_address": foreign_addr,
                            "state": parts[3] if len(parts) > 4 else "N/A",
                            "pid": pid
                        })
        else:
            cmd = "netstat -tuln"
            output = subprocess.check_output(cmd, shell=True).decode("utf-8", errors="ignore")
            for line in output.strip().splitlines()[2:]:
                parts = line.split()
                if len(parts) >= 4:
                    connections.append({
                        "proto": parts[0],
                        "local_address": parts[3],
                        "foreign_address": parts[4] if len(parts) > 4 else "*:*",
                        "state": parts[5] if len(parts) > 5 else "LISTEN"
                    })
    except Exception as ex:
        connections.append({"error": str(ex)})
    return connections
