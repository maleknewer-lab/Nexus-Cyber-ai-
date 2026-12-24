#!/usr/bin/env python3
"""
Nexus Cyber-AI — local web interface.

    python nexus_web.py            # opens http://127.0.0.1:8765
    python nexus_web.py --port 9000 --no-browser

Runs the same pipeline as ``nexus_cli.py``. The server listens on 127.0.0.1
only; that is deliberately not configurable, because anyone who can reach the
page can start scans.
"""

from __future__ import annotations

import argparse
import logging
import os
import threading
import webbrowser

import uvicorn

from core.proc import use_env_tools
from webui.app import ROOT, create_app

HOST = "127.0.0.1"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="nexus-web", description="Nexus Cyber-AI local web UI.")
    parser.add_argument("--port", type=int, default=8765, help="Local port (default 8765).")
    parser.add_argument("--no-browser", action="store_true", help="Do not open the browser.")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    # Relative paths in scope files (e.g. code_path) are relative to the repo.
    os.chdir(ROOT)
    use_env_tools()

    url = f"http://{HOST}:{args.port}"
    print(f"Nexus web UI: {url}  (Ctrl+C to stop)")
    if not args.no_browser:
        timer = threading.Timer(1.5, webbrowser.open, [url])
        timer.daemon = True
        timer.start()
    uvicorn.run(create_app(), host=HOST, port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
