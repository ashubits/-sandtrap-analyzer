"""
Logging utility for Dynamic Agent.
"""
import sys
from io import StringIO
from datetime import datetime

class AgentLogger:
    def __init__(self):
        self.buffer = StringIO()

    def log(self, level: str, message: str):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        entry = f"[{timestamp}] [{level.upper()}] {message}\n"
        sys.stdout.write(entry)
        self.buffer.write(entry)

    def info(self, message: str):
        self.log("INFO", message)

    def error(self, message: str):
        self.log("ERROR", message)

    def warning(self, message: str):
        self.log("WARN", message)

    def debug(self, message: str):
        pass

    def get_logs(self, max_bytes: int = 1000000) -> str:
        content = self.buffer.getvalue()
        return content[-max_bytes:]

logger = AgentLogger()
