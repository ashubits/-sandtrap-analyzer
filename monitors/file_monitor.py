"""
File Activity Monitor.
"""
import os
from config import WORKSPACE_DIR

def get_workspace_files() -> list:
    files_list = []
    try:
        for root, _, filenames in os.walk(WORKSPACE_DIR):
            for fname in filenames:
                fpath = os.path.join(root, fname)
                rel_path = os.path.relpath(fpath, WORKSPACE_DIR)
                size = os.path.getsize(fpath)
                mtime = os.path.getmtime(fpath)
                files_list.append({
                    "relative_path": rel_path,
                    "size_bytes": size,
                    "modified_time": mtime
                })
    except Exception as ex:
        files_list.append({"error": str(ex)})
    return files_list
