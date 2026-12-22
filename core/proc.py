"""
Subprocess helper shared by the modules that drive external scanners.

Exists for Windows: npm is installed there as ``npm.cmd``, which
``subprocess.run(["npm", ...])`` cannot find, and tool output is UTF-8 while
Python would decode it with the legacy ANSI code page.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from typing import List

_IS_WINDOWS = os.name == "nt"


def run_tool(cmd: List[str], **kwargs) -> subprocess.CompletedProcess:
    """``subprocess.run`` with captured UTF-8 text output and Windows lookup."""
    if _IS_WINDOWS:
        cmd = [shutil.which(cmd[0]) or cmd[0], *cmd[1:]]
    env = dict(os.environ)
    env.setdefault("PYTHONUTF8", "1")  # semgrep reads rules and prints as UTF-8
    return subprocess.run(
        cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
        env=env, **kwargs,
    )
