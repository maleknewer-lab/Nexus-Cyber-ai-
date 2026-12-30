"""Readiness checks of the DAST tools, with the real wording of docker and nuclei."""

import subprocess
from types import SimpleNamespace

import pytest

from modules import dast_env

IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
STOPPED = [
    # Docker Desktop on Windows, older and newer client
    'error during connect: Get "http://%2F%2F.%2Fpipe%2FdockerDesktopLinuxEngine/v1.47/version": '
    "open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified.",
    "failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine; check if the "
    "path is correct and if the daemon is running",
    "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
]


@pytest.fixture
def tools(monkeypatch):
    """Answers per command word (``docker version`` -> "version"); records the calls."""
    state = SimpleNamespace(answers={}, calls=[])

    def run(cmd, **kwargs):
        state.calls.append(cmd)
        assert kwargs["timeout"]
        code, out, err = state.answers[cmd[1]]
        return SimpleNamespace(returncode=code, stdout=out, stderr=err)

    monkeypatch.setattr(dast_env, "run_tool", run)
    monkeypatch.setattr(dast_env.shutil, "which", lambda n: "/x/" + n)
    return state


def test_docker_ready(tools):
    tools.answers = {"version": (0, "linux\n", ""), "image": (0, "sha256:1\n", "")}
    assert dast_env.check_docker(IMAGE).state == "ok"


@pytest.mark.parametrize("error", STOPPED)
def test_docker_engine_stopped(tools, error):
    tools.answers = {"version": (1, "\n", error)}
    check = dast_env.check_docker(IMAGE)
    assert (check.state, check.code) == ("fail", "docker_stopped")
    assert "Start Docker Desktop" in check.message()


def test_docker_no_permission_is_not_called_stopped(tools):
    tools.answers = {"version": (1, "", "error during connect: open //./pipe/docker_engine: Access is denied.")}
    assert dast_env.check_docker(IMAGE).code == "docker_error"


def test_docker_hanging_counts_as_not_running(tools, monkeypatch):
    def hang(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 1)
    monkeypatch.setattr(dast_env, "run_tool", hang)
    assert dast_env.check_docker(IMAGE).code == "docker_stopped"


def test_docker_windows_containers(tools):
    tools.answers = {"version": (0, "windows\n", "")}
    assert dast_env.check_docker(IMAGE).code == "docker_windows_containers"


def test_missing_image_only_warns(tools):
    tools.answers = {"version": (0, "linux\n", ""), "image": (1, "", "No such image")}
    check = dast_env.check_docker(IMAGE)
    assert (check.state, check.command) == ("warn", f"docker pull {IMAGE}")


def test_programs_not_installed(monkeypatch):
    monkeypatch.setattr(dast_env.shutil, "which", lambda n: None)
    assert dast_env.check_docker(IMAGE).code == "docker_missing"
    assert dast_env.check_nuclei().code == "nuclei_missing"


# What nuclei 3.11.1 prints (on stderr).
TV = "[\x1b[34mINF\x1b[0m] Public nuclei-templates version: {}(/home/u/nuclei-templates)\n"


def test_nuclei_templates(tools, monkeypatch):
    tools.answers = {"-templates-version": (0, "", TV.format("v10.2.0 "))}
    assert dast_env.check_nuclei().state == "ok"
    tools.answers = {"-templates-version": (0, "", TV.format(" "))}
    check = dast_env.check_nuclei()
    assert check.code == "nuclei_templates_missing"
    # Not nuclei's own download: it gives up after 30 seconds.
    assert check.command.startswith("git clone") and '"/home/u/nuclei-templates"' in check.command
    monkeypatch.setattr(dast_env.shutil, "which", lambda n: None if n == "git" else "/x/" + n)
    assert "-update-templates" in dast_env.check_nuclei().command
    assert dast_env.check_nuclei(own_templates=True).state == "ok"


def test_nuclei_templates_without_recorded_version(tools, tmp_path):
    """Seen on Windows: the folder is full, but nuclei never recorded a version."""
    folder = tmp_path / "Game On (1)" / "nuclei-templates"
    (folder / "http").mkdir(parents=True)
    tools.answers = {"-templates-version": (0, "", TV.format(" ").replace("/home/u/nuclei-templates", str(folder))
                                            + "[INF] Custom S3 templates location: /x (y)\n")}
    assert dast_env.check_nuclei().code == "nuclei_templates_missing"  # an empty folder
    (folder / "http" / "a.yaml").write_text("id: a")
    (folder / "README.md").write_text("x")
    check = dast_env.check_nuclei()
    assert (check.state, check.code) == ("warn", "nuclei_templates_unfinished")
    assert check.detail == f"1 templates in {folder}, an unknown number missing"

    # A complete "git clone" records no version either, and nothing is wrong with it.
    (folder / "templates-checksum.txt").write_text("README.md:1\nhttp/a.yaml:2\n")
    git = folder / ".git"
    git.mkdir()
    (git / "HEAD").write_text("e7a2\n")
    (git / "packed-refs").write_text("# pack-refs with: peeled\ne7a2 refs/tags/v10.5.4\n")
    check = dast_env.check_nuclei()
    assert (check.state, check.detail) == ("ok", "1 templates v10.5.4")

    (folder / "templates-checksum.txt").write_text("http/a.yaml:2\nhttp/gone.yaml:3\n")
    check = dast_env.check_nuclei()
    assert check.state == "warn" and check.detail.endswith("1 missing")
    assert check.command == f'git -C "{folder}" checkout HEAD -- .'


def test_nuclei_that_does_not_start(tools, monkeypatch):
    def blocked(cmd, **kwargs):
        raise OSError("[WinError 225] the file contains a virus or potentially unwanted software")
    monkeypatch.setattr(dast_env, "run_tool", blocked)
    check = dast_env.check_nuclei()
    assert check.code == "nuclei_error" and "WinError 225" in check.detail
