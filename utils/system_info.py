"""
System Information Collector.
"""
import os
import platform
import socket
import sys

def is_admin() -> bool:
    try:
        if sys.platform == "win32":
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            return os.getuid() == 0
    except Exception:
        return False

def get_system_summary() -> dict:
    local_ip = "127.0.0.1"
    try:
        local_ip = socket.gethostbyname(socket.gethostname())
    except Exception:
        pass

    return {
        "os": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "hostname": socket.gethostname(),
        "local_ip": local_ip,
        "python_version": platform.python_version(),
        "is_admin": is_admin(),
    }
