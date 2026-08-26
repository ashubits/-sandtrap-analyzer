"""
Dynamic Agent Main Entry Point.
"""
import argparse
import sys
import os

# Ensure project root is in sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import DEFAULT_HOST, DEFAULT_PORT, AGENT_VERSION
from server import start_server
from utils.logger import logger

def main():
    parser = argparse.ArgumentParser(description="Dynamic Agent Daemon")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Host IP to bind (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Port to listen on (default: 8000)")
    parser.add_argument("--version", action="version", version=f"Dynamic Agent v{AGENT_VERSION}")
    
    args = parser.parse_args()
    
    logger.info(f"Initializing Dynamic Agent v{AGENT_VERSION}...")
    start_server(host=args.host, port=args.port)

if __name__ == "__main__":
    main()
