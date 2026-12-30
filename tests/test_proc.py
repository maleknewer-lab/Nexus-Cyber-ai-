"""run_tool: output decoding and the Windows executable lookup."""

import sys
import types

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
    monkeypatch.setattr(proc, "_extra_dirs", lambda: [])
    proc.use_env_tools()
    proc.use_env_tools()
    assert proc.os.environ["PATH"].split(proc.os.pathsep) == [
        str(proc.Path(sys.executable).parent), "other"]


def test_tools_installed_after_start_are_found(monkeypatch, tmp_path):
    tools, new, docker = tmp_path / "tools", tmp_path / "new", tmp_path / "Docker/Docker/resources/bin"
    for folder in (tools, new, docker):
        folder.mkdir(parents=True)
    monkeypatch.setattr(proc, "_IS_WINDOWS", True)
    monkeypatch.setattr(proc, "TOOLS_DIR", tools)
    monkeypatch.setattr(proc, "_registry_path", lambda: ["other", str(new), str(tmp_path / "gone")])
    monkeypatch.setenv("ProgramFiles", str(tmp_path))
    monkeypatch.setenv("PATH", "other")
    proc.use_env_tools()
    proc.use_env_tools()
    assert proc.os.environ["PATH"].split(proc.os.pathsep)[1:] == ["other", str(tools), str(new), str(docker)]


def test_registry_path_reads_machine_then_user(monkeypatch):
    class Key:
        def __init__(self, root): self.root = root
        def __enter__(self): return self.root
        def __exit__(self, *exc): return False

    winreg = types.SimpleNamespace(
        HKEY_LOCAL_MACHINE="m", HKEY_CURRENT_USER="u", OpenKey=lambda root, key: Key(root),
        QueryValueEx=lambda root, name: ({"m": r"C:\a; C:\b;", "u": r"C:\c"}[root], 2))
    monkeypatch.setitem(sys.modules, "winreg", winreg)
    assert proc._registry_path() == [r"C:\a", r"C:\b", r"C:\c"]
