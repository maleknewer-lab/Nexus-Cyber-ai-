"""
Is everything the DAST module needs in place?

Each check returns a :class:`Check` with a stable ``code``. The DAST module turns
a failed one into its diagnostic, and the web UI shows them all before a scan
(in Arabic, by ``code``), so both name the cause and not just the raw error of a
tool. Nothing here starts, installs or downloads anything.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

from core.proc import run_tool

OK, WARN, FAIL = "ok", "warn", "fail"

_TIMEOUT = 25  # seconds; Docker Desktop can hang while its engine starts

_MESSAGES = {
    "docker_missing": "The docker command was not found, and ZAP runs in Docker. Install Docker "
                      "Desktop (https://www.docker.com/products/docker-desktop/) and start it.",
    "docker_stopped": "Docker is installed but its engine is not running. Start Docker Desktop, wait "
                      "until it says that the engine is running, then scan again.",
    "docker_windows_containers": "Docker Desktop is set to Windows containers, and ZAP is a Linux image. "
                                 "Choose 'Switch to Linux containers' in the menu of its tray icon.",
    "docker_error": "Docker is installed but refused the request.",
    "zap_image_missing": "The ZAP image is not on this computer yet. The scan downloads it first, "
                         "which can take long.",
    "nuclei_missing": "The nuclei command was not found. Put the program from "
                      "https://github.com/projectdiscovery/nuclei/releases in the `tools` folder of "
                      "this project, or in a folder that is on PATH.",
    "nuclei_error": "nuclei is installed but does not start.",
    "nuclei_templates_missing": "nuclei has no templates, so it has nothing to check. Download them once.",
    "nuclei_templates_unfinished": "Some nuclei templates are missing, so some checks do not run. The scan "
                                   "uses those that are there. Get the missing ones: nuclei's own download "
                                   "gives up after 30 seconds, git does not.",
    "no_urls": "The target has no `urls` in the scope file, so there is nothing to scan.",
    "target_down": "The target does not answer. Start the application, then scan again.",
}


@dataclass
class Check:
    subject: str                   # "zap", "nuclei" or "target"
    state: str                     # OK | WARN | FAIL
    code: str
    detail: str = ""               # what the tool said, or the address
    command: Optional[str] = None  # what the user can run to fix it

    def message(self) -> str:
        parts = [_MESSAGES.get(self.code, self.code)]
        if self.command:
            parts.append(f"Run: {self.command}")
        if self.detail:
            parts.append(f"({self.detail})")
        return " ".join(parts)

    def to_dict(self) -> dict:
        return asdict(self)


class NotReadyError(RuntimeError):
    """A tool cannot run; carries the check that says why."""

    def __init__(self, check: Check) -> None:
        super().__init__(check.message())
        self.check = check


def _plain(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text or "")


def _clean(text: str) -> str:
    return re.sub(r"\s+", " ", _plain(text)).strip()[-300:]


def _docker_problem(detail: str) -> str:
    low = detail.lower()
    if "permission denied" in low or "access is denied" in low:
        return "docker_error"
    # Windows: "open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file
    # specified." The pipe exists only while the engine runs.
    stopped = ("/pipe/", "npipe:", "cannot connect to the docker daemon", "error during connect",
               "failed to connect to the docker api", "docker desktop is not running")
    return "docker_stopped" if any(s in low for s in stopped) else "docker_error"


def check_docker(image: str) -> Check:
    """Can Docker run the ZAP image now?"""
    if shutil.which("docker") is None:
        return Check("zap", FAIL, "docker_missing")
    try:
        proc = run_tool(["docker", "version", "--format", "{{.Server.Os}}"], timeout=_TIMEOUT)
        server = proc.stdout.strip().lower()
        if proc.returncode != 0 or not server:
            detail = _clean(proc.stderr or proc.stdout)
            return Check("zap", FAIL, _docker_problem(detail), detail)
        if server == "windows":
            return Check("zap", FAIL, "docker_windows_containers")
        found = run_tool(["docker", "image", "inspect", "--format", "{{.Id}}", image], timeout=_TIMEOUT)
    except subprocess.TimeoutExpired:
        return Check("zap", FAIL, "docker_stopped", f"no answer from Docker in {_TIMEOUT} seconds")
    except OSError as exc:
        return Check("zap", FAIL, "docker_error", _clean(str(exc)))
    if found.returncode != 0:
        return Check("zap", WARN, "zap_image_missing", command=f"docker pull {image}")
    return Check("zap", OK, "ok")


def _count_templates(folder: str) -> int:
    return sum(name.endswith((".yaml", ".yml"))
               for _, _, files in os.walk(folder) for name in files)


def _missing_templates(folder: str) -> Optional[int]:
    """How many files of the release are not there; ``None`` if that cannot be told."""
    try:
        # Part of every release: one "path:sha1" line per file.
        lines = (Path(folder) / "templates-checksum.txt").read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return None
    paths = [line.rpartition(":")[0] for line in lines if ":" in line]
    if not paths:
        return None
    # README.md and names with a leading dot are left out by nuclei's own download.
    return sum(p.endswith((".yaml", ".yml")) and not os.path.exists(os.path.join(folder, p)) for p in paths)


def _git_version(folder: str) -> str:
    """The release tag that a ``git clone`` of the templates is at, if any."""
    git = Path(folder) / ".git"
    try:
        head = (git / "HEAD").read_text(encoding="utf-8").strip()
        for line in (git / "packed-refs").read_text(encoding="utf-8").splitlines():
            sha, _, ref = line.partition(" ")
            if sha == head and ref.startswith("refs/tags/"):
                return ref[len("refs/tags/"):]
    except (OSError, UnicodeDecodeError):
        pass
    return ""


def _templates_command(folder: str, nuclei: str) -> str:
    """What gets the templates into ``folder``."""
    # nuclei allows its download 30 seconds in all, too short for a slow line, and then
    # ends with exit code 0 and one warning.
    if folder and shutil.which("git"):
        if os.path.isdir(os.path.join(folder, ".git")):
            return f'git -C "{folder}" checkout HEAD -- .'
        if not os.path.isdir(folder) or not os.listdir(folder):
            return f'git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates.git "{folder}"'
    # The full path: the folder may be known to us but not to the user's shell.
    program = f'& "{nuclei}"' if os.name == "nt" else "nuclei"
    return f"{program} -update-templates"


def check_nuclei(own_templates: bool = False) -> Check:
    """Is nuclei there, and does it have templates? ``own_templates``: the caller names them."""
    path = shutil.which("nuclei")
    if path is None:
        return Check("nuclei", FAIL, "nuclei_missing")
    try:
        # Prints "Public nuclei-templates version: v10.2.0 (C:\...)". nuclei records the
        # version only at the end of its own download: empty also when the templates came
        # from "git clone", so then look at the files themselves.
        proc = run_tool(["nuclei", "-templates-version", "-disable-update-check"], timeout=_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return Check("nuclei", FAIL, "nuclei_error", _clean(str(exc)))
    output = _clean(proc.stdout + " " + proc.stderr)
    if proc.returncode != 0:
        return Check("nuclei", FAIL, "nuclei_error", output)
    unrecorded = re.search(r"templates version:\s*(?:\((.*)\)|$)", _plain(proc.stdout + "\n" + proc.stderr), re.M)
    if not own_templates and unrecorded:
        folder = unrecorded[1] or ""
        count = _count_templates(folder) if folder else 0
        command = _templates_command(folder, path)
        if not count:
            return Check("nuclei", FAIL, "nuclei_templates_missing", folder, command)
        missing = _missing_templates(folder)
        if missing != 0:
            lost = "an unknown number" if missing is None else str(missing)
            return Check("nuclei", WARN, "nuclei_templates_unfinished",
                         f"{count} templates in {folder}, {lost} missing", command)
        return Check("nuclei", OK, "ok", f"{count} templates {_git_version(folder)}".strip())
    return Check("nuclei", OK, "ok")
