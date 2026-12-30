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
import sys
from pathlib import Path
from typing import List

_IS_WINDOWS = os.name == "nt"

#: Programs put here (e.g. nuclei.exe) are found without changing PATH. Not in git.
TOOLS_DIR = Path(__file__).resolve().parent.parent / "tools"


def _registry_path() -> List[str]:
    """PATH as Windows would give it to a program that starts now."""
    import winreg

    dirs: List[str] = []
    for root, key in (
        (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
        (winreg.HKEY_CURRENT_USER, "Environment"),
    ):
        try:
            with winreg.OpenKey(root, key) as handle:
                value = str(winreg.QueryValueEx(handle, "Path")[0])
        except OSError:
            continue
        dirs += [os.path.expandvars(d.strip()) for d in value.split(";") if d.strip()]
    return dirs


def _extra_dirs() -> List[str]:
    """Folders to search after PATH."""
    dirs = [str(TOOLS_DIR)]
    if _IS_WINDOWS:
        # A tool installed after our window was opened is missing from our PATH.
        dirs += _registry_path()
        dirs.append(os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"),
                                 "Docker", "Docker", "resources", "bin"))
    return [d for d in dirs if os.path.isdir(d)]


def use_env_tools() -> None:
    """
    Find semgrep in this Python's environment even if it was not activated, and
    tools that are installed but not on our PATH. Safe to call again.
    """
    scripts = str(Path(sys.executable).parent)
    path = os.environ.get("PATH", "")
    if scripts not in path.split(os.pathsep):
        path = scripts + os.pathsep + path
    known = {os.path.normcase(d) for d in path.split(os.pathsep)}
    for extra in _extra_dirs():
        if os.path.normcase(extra) not in known:
            known.add(os.path.normcase(extra))
            path += os.pathsep + extra
    os.environ["PATH"] = path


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
