"""
Global configuration settings for Dynamic Agent.
"""
import os
import sys

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8000
AGENT_VERSION = "1.0.0"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LIBS_DIR = os.path.join(BASE_DIR, "libs")
LOG_DIR = os.path.join(BASE_DIR, "logs")
WORKSPACE_DIR = os.path.join(BASE_DIR, "workspace")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")

# Automatically inject embedded standalone libraries into sys.path
if os.path.exists(LIBS_DIR) and LIBS_DIR not in sys.path:
    sys.path.insert(0, LIBS_DIR)

os.makedirs(LIBS_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)
os.makedirs(WORKSPACE_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

