"""run_tool: output decoding and the Windows executable lookup."""

import sys

from core import proc


def test_captures_utf8_output():
    code = "import sys; sys.stdout.buffer.write('مرحبا'.encode() + b'\\xff')"
    assert proc.run_tool([sys.executable, "-c", code]).stdout == "مرحبا\ufffd"


def test_windows_resolves_cmd_shims(monkeypatch):
    seen = []
    monkeypatch.setattr(proc, "_IS_WINDOWS", True)
    monkeypatch.setattr(proc.shutil, "which", lambda n: rf"C:\nodejs\{n}.cmd")
    monkeypatch.setattr(proc.subprocess, "run", lambda cmd, **kw: seen.append(cmd))
    proc.run_tool(["npm", "audit"])
    assert seen == [[r"C:\nodejs\npm.cmd", "audit"]]


def test_env_tools_are_added_to_path_once(monkeypatch):
    monkeypatch.setenv("PATH", "other")
    proc.use_env_tools()
    proc.use_env_tools()
    assert proc.os.environ["PATH"].split(proc.os.pathsep) == [
        str(proc.Path(sys.executable).parent), "other"]
