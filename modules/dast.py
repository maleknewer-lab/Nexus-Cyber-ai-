"""
DAST module — dynamic testing of a running web app via OWASP ZAP and nuclei.

Both scanners are driven as external tools and their JSON output is mapped onto
the unified :class:`~core.finding.Finding` schema:

* **OWASP ZAP** — the official packaged scans (``zap-baseline.py`` for passive,
  ``zap-full-scan.py`` for active) write a JSON report (``-J``). ZAP is run from
  a local install if its scripts are on ``PATH``, otherwise from the official
  Docker image (see ``_container_url`` for how it reaches an app on localhost).
* **nuclei** — template scanner, run with ``-jsonl`` (one JSON object per line).
  Interactsh (external out-of-band callbacks) is disabled and ``dos`` templates
  are excluded.

Safety
------
* The orchestrator authorizes the target; this module re-checks **every base
  URL** with ``scope.authorize`` right before launching a scanner (fail-closed).
* Results are post-filtered: any alert/match on a URL outside the target's
  scope (e.g. after a redirect or a crawl that wandered off) is dropped and
  logged, never reported as in-scope.
* **Passive by default.** ZAP's active scan sends attack payloads, so it runs
  only when BOTH the caller asks for it (option ``active=True`` / CLI
  ``--dast-active``) AND the target opts in with ``allow_active_scan: true`` in
  scope.yaml. Otherwise the passive baseline runs.
* Degrades gracefully: a missing tool, a stopped Docker engine or a target that
  does not answer becomes an informational diagnostic finding that names the cause
  (``modules/dast_env.py``) instead of crashing the pipeline. ``preflight`` reports
  the same before a scan.
"""

from __future__ import annotations

import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

import requests

from core.finding import Finding, FindingStatus, OwaspCategory, Severity
from core.module_base import Module
from core.owasp_map import owasp_from_cwes, owasp_from_tags
from core.proc import run_tool, use_env_tools
from core.scope import Scope, Target, TargetType
from modules import dast_env
from modules.dast_env import Check, NotReadyError

_ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
_ZAP_BASELINE = "zap-baseline.py"
_ZAP_FULL = "zap-full-scan.py"

# Docker Desktop (Windows, macOS) runs containers in a VM, where "localhost" is the
# container itself unless host networking was switched on; this name is the computer.
_DOCKER_DESKTOP = sys.platform in ("win32", "darwin")
_DOCKER_HOST = "host.docker.internal"
_LOOPBACK = ("localhost", "127.0.0.1", "::1")

# ZAP riskcode -> Severity. (ZAP has no "critical".)
_ZAP_RISK = {"0": Severity.INFO, "1": Severity.LOW, "2": Severity.MEDIUM, "3": Severity.HIGH}

_NUCLEI_SEVERITY = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}

# How many affected instances (URLs) to keep as evidence per ZAP alert.
_MAX_INSTANCES = 10


# From this share of failed requests on, few or no results say little about the target.
_MANY_ERRORS = 0.5


@dataclass
class NucleiRun:
    """What nuclei printed, and what it says it did."""

    lines: List[str]                                     # findings, JSON lines
    stats: Dict[str, int] = field(default_factory=dict)  # templates, requests, errors; {} = unknown
    failure: str = ""                                    # why it ended early, if it did


def _nuclei_stats(stderr: str) -> Dict[str, int]:
    """The last statistics line (``-stats-json``); its numbers are strings, or "n/a"."""
    stats: Dict[str, int] = {}
    for line in stderr.splitlines():
        if not line.startswith("{"):
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict) and "templates" in data:
            stats = {key: int(value) if (value := str(data.get(key, ""))).isdigit() else 0
                     for key in ("templates", "requests", "errors")}
    return stats


def _nuclei_errors(stderr: str) -> str:
    """The lines in which nuclei says why it stopped, else the end of what it printed."""
    lines = [line.strip() for line in stderr.splitlines() if line.strip() and not line.startswith("{")]
    fatal = [line for line in lines if line.startswith(("[FTL]", "[ERR]"))]
    return "\n".join(fatal or lines)[-500:]


def _text(output) -> str:
    """``TimeoutExpired`` can carry bytes even when the run was in text mode."""
    return output.decode("utf-8", "replace") if isinstance(output, bytes) else output or ""


def _strip_html(text: str) -> str:
    text = re.sub(r"<[^>]+>", " ", text or "")
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def _as_list(value) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v is not None and str(v).strip()]
    return [str(value)]


def _affected(instance: Dict[str, Any]) -> str:
    """``METHOD /path param``: an instance without its volatile values."""
    path = urlsplit(str(instance.get("uri", ""))).path or "/"
    return " ".join(p for p in (str(instance.get("method") or ""), path,
                                str(instance.get("param") or "")) if p)


def _container_url(base_url: str) -> str:
    """The address of ``base_url`` as a Docker Desktop container sees it."""
    parts = urlsplit(base_url)
    if parts.hostname not in _LOOPBACK:
        return base_url
    port = f":{parts.port}" if parts.port else ""
    return parts._replace(netloc=_DOCKER_HOST + port).geturl()


def _in_scope(scope: Scope, target: Target, url: str) -> bool:
    return bool(url) and scope.is_authorized(target.name, url)


# ---------------------------------------------------------------------------
# Parsers — pure functions, unit-tested with canned tool output.
# ---------------------------------------------------------------------------

def parse_zap_json(
    data: Dict[str, Any], target: Target, scope: Scope, module_name: str = "dast",
) -> List[Finding]:
    """Map a ZAP JSON report (``-J``) to Findings; drops out-of-scope instances."""
    findings: List[Finding] = []
    for site in data.get("site", []) or []:
        site_name = str(site.get("@name", ""))
        for alert in site.get("alerts", []) or []:
            instances = alert.get("instances", []) or []
            in_scope = [i for i in instances if _in_scope(scope, target, str(i.get("uri", "")))]
            if instances and not in_scope:
                continue  # every affected URL is out of scope -> not ours to report
            if not instances and not _in_scope(scope, target, site_name):
                continue

            cweid = alert.get("cweid")
            plugin = str(alert.get("pluginid", ""))
            title = str(alert.get("alert") or alert.get("name") or f"ZAP alert {plugin}")
            confidence = str(alert.get("confidence", ""))
            location = str(in_scope[0].get("uri")) if in_scope else site_name

            tags = ["zap", f"zap-plugin-{plugin}"]
            if cweid not in (None, "", "-1", -1, "0", 0):
                tags.append(f"CWE-{cweid}")
            if alert.get("wascid") not in (None, "", "-1", "0"):
                tags.append(f"WASC-{alert.get('wascid')}")

            references = [
                u for u in re.findall(r"https?://[^\s<>\"]+", str(alert.get("reference", "")))
            ]

            findings.append(Finding(
                title=title[:200],
                severity=_ZAP_RISK.get(str(alert.get("riskcode", "")), Severity.INFO),
                owasp_category=owasp_from_cwes([cweid]),
                target=target.name,
                source_module=module_name,
                # ZAP confidence "0" means a user already marked it a false positive.
                status=FindingStatus.FALSE_POSITIVE if confidence == "0" else FindingStatus.OPEN,
                description=_strip_html(str(alert.get("desc", ""))),
                evidence={
                    "tool": "zap",
                    "check_id": f"zap-{plugin}",
                    "confidence": {"1": "low", "2": "medium", "3": "high", "4": "confirmed"}.get(confidence, confidence),
                    "instance_count": len(in_scope),
                    "instances": [
                        {k: i.get(k) for k in ("uri", "method", "param", "attack", "evidence") if i.get(k)}
                        for i in in_scope[:_MAX_INSTANCES]
                    ],
                    # All of them, so a false-positive mark cannot hide a new URL.
                    "affected": sorted({_affected(i) for i in in_scope}),
                },
                location=location,
                remediation=_strip_html(str(alert.get("solution", ""))) or None,
                references=references,
                tags=tags,
            ))
    return findings


def parse_nuclei_jsonl(
    lines: Iterable[str], target: Target, scope: Scope, module_name: str = "dast",
) -> List[Finding]:
    """Map nuclei ``-jsonl`` output to Findings; drops out-of-scope matches."""
    findings: List[Finding] = []
    for line in lines:
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            result = json.loads(line)
        except json.JSONDecodeError:
            continue

        matched = str(result.get("matched-at") or result.get("url") or result.get("host") or "")
        if not _in_scope(scope, target, matched):
            continue

        info = result.get("info", {}) or {}
        classification = info.get("classification", {}) or {}
        template_id = str(result.get("template-id", "nuclei-template"))
        tags = _as_list(info.get("tags"))
        cwes = _as_list(classification.get("cwe-id"))
        cves = _as_list(classification.get("cve-id"))

        owasp = owasp_from_cwes(cwes)
        if owasp == OwaspCategory.UNMAPPED:
            owasp = OwaspCategory.A06_VULNERABLE_COMPONENTS if cves else owasp_from_tags(tags)

        cvss = classification.get("cvss-score")
        try:
            cvss = float(cvss) if cvss not in (None, "") else None
        except (TypeError, ValueError):
            cvss = None

        name = str(info.get("name") or template_id)
        if result.get("matcher-name"):
            name = f"{name} [{result['matcher-name']}]"

        findings.append(Finding(
            title=name[:200],
            severity=_NUCLEI_SEVERITY.get(str(info.get("severity", "")).lower(), Severity.INFO),
            owasp_category=owasp,
            target=target.name,
            source_module=module_name,
            description=str(info.get("description", "")).strip(),
            evidence={
                "tool": "nuclei",
                "check_id": template_id,
                "type": result.get("type"),
                "matcher": result.get("matcher-name"),
                "extracted": (result.get("extracted-results") or [])[:10],
                "curl": (result.get("curl-command") or "")[:1000] or None,
            },
            location=matched,
            remediation=(str(info.get("remediation")).strip() or None) if info.get("remediation") else None,
            references=_as_list(info.get("reference")),
            cvss_score=cvss,
            tags=["nuclei", template_id] + [c.upper() for c in cves] + [c.upper() for c in cwes] + tags,
        ))
    return findings


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------

class DastModule(Module):
    """
    Options
    -------
    tools:          subset of ``["zap", "nuclei"]`` (default: both).
    active:         request ZAP's active scan (also needs ``allow_active_scan``
                    on the target in scope.yaml). Default False.
    zap_docker_image: image used when ZAP is not installed locally.
    zap_minutes:    spider duration for ZAP (``-m``), default 5.
    nuclei_templates / nuclei_tags / nuclei_severity: passed to nuclei.
    nuclei_rate_limit: requests/second for nuclei, default 50.
    timeout:        per-tool timeout in seconds, default 3600.
    """

    name = "dast"
    supported_types = (TargetType.WEB,)

    def coverage(self, target: Target) -> Dict[str, List[str]]:
        # The active scan includes the passive one.
        zap = ["passive"] + (["active"] if self.active_scan_allowed(target) else [])
        nuclei = [f"{key}:{value}" for key in ("nuclei_templates", "nuclei_tags", "nuclei_severity")
                  for value in _as_list(self.options.get(key)) or ["all"]]
        reach = {"zap": [*zap, *target.urls], "nuclei": [*nuclei, *target.urls]}
        tools = [t.lower() for t in self.options.get("tools", ["zap", "nuclei"])]
        return {t: reach[t] for t in tools if t in reach}

    def run(self, target: Target, scope: Scope) -> List[Finding]:
        if not target.urls:
            return [self._info(
                target, "DAST skipped: no urls",
                f"Target {target.name!r} declares no `urls` in scope.yaml, so "
                "there is nothing to scan dynamically.",
            )]

        tools = [t.lower() for t in self.options.get("tools", ["zap", "nuclei"])]
        findings: List[Finding] = []
        for base_url in target.urls:
            # Fail-closed: re-authorize the exact URL right before scanning it.
            # A ScopeError here propagates and aborts the run (safety stop).
            scope.authorize(target.name, base_url)
            for tool, scan in (("zap", self._zap), ("nuclei", self._nuclei)):
                if tool not in tools:
                    continue
                # Also between the tools: the first can bring the target down.
                if not self._answers(base_url):
                    down = Check("target", dast_env.FAIL, "target_down", base_url)
                    findings.append(self._info(
                        target, f"Target does not answer, {tool} did not run",
                        down.message(), base_url, tool=tool))
                    continue
                findings.extend(scan(target, scope, base_url) + self._stopped(target, base_url, tool))
        return findings

    def preflight(self, targets: Sequence[Target], scope: Scope) -> List[Check]:
        """Check the tools and every target URL without scanning anything."""
        use_env_tools()  # sees what was installed since we started
        tools = [t.lower() for t in self.options.get("tools", ["zap", "nuclei"])]
        checks: List[Check] = []
        for target in targets:
            for base_url in target.urls:
                scope.authorize(target.name, base_url)
                up = self._answers(base_url)
                checks.append(Check("target", dast_env.OK if up else dast_env.FAIL,
                                    "ok" if up else "target_down", base_url))
            if not target.urls:
                checks.append(Check("target", dast_env.FAIL, "no_urls", target.name))
        if "zap" in tools:
            local = self._local_zap(_ZAP_BASELINE)
            checks.append(Check("zap", dast_env.OK, "ok") if local
                          else dast_env.check_docker(self._zap_image()))
        if "nuclei" in tools:
            checks.append(self._check_nuclei())
        return checks

    def _stopped(self, target: Target, base_url: str, tool: str) -> List[Finding]:
        """A target that went down during the scan was only checked in part."""
        if self._answers(base_url):
            return []
        return [self._info(
            target, f"Target does not answer after the {tool} scan",
            f"{base_url} gives no answer after {tool} ran. The scan is incomplete, so few or no results do "
            "not mean that the target is safe. Start the target again and lower the request rate.",
            base_url, tool=tool)]

    # Isolated so tests can monkeypatch it without a running target.
    def _answers(self, base_url: str) -> bool:
        try:
            requests.get(base_url, timeout=15, verify=False, allow_redirects=False, stream=True).close()
        except requests.RequestException:
            return False
        return True

    # ---- ZAP ----------------------------------------------------------

    def active_scan_allowed(self, target: Target) -> bool:
        return bool(self.options.get("active")) and bool(target.allow_active_scan)

    def _zap(self, target: Target, scope: Scope, base_url: str) -> List[Finding]:
        active = self.active_scan_allowed(target)
        if self.options.get("active") and not target.allow_active_scan:
            self.log.warning(
                "Active scan requested but target %r lacks allow_active_scan: true; "
                "running passive baseline only.", target.name,
            )
        try:
            data = self._run_zap(base_url, active)
        except NotReadyError as exc:
            title = ("DAST dependency missing: OWASP ZAP" if exc.check.code == "docker_missing"
                     else "ZAP did not run: Docker is not ready")
            return [self._info(target, title, str(exc), base_url, tool="zap")]
        except Exception as exc:  # noqa: BLE001
            return [self._info(target, "ZAP run failed", str(exc), base_url, tool="zap")]
        findings = parse_zap_json(data, target, scope, self.name)
        for f in findings:
            f.evidence["scan_mode"] = "active" if active else "passive"
        self.runs.append({"tool": "zap", "url": base_url, "findings": len(findings)})
        return findings

    def _zap_image(self) -> str:
        return self.options.get("zap_docker_image", _ZAP_IMAGE)

    @staticmethod
    def _local_zap(script: str) -> bool:
        # Windows cannot start a .py file as a program, so there it is always Docker.
        return sys.platform != "win32" and shutil.which(script) is not None

    def _zap_command(self, base_url: str, active: bool, workdir: Path, report: str,
                     container: str = "nexus-zap") -> List[str]:
        script = _ZAP_FULL if active else _ZAP_BASELINE
        args = ["-t", base_url, "-J", report, "-m", str(int(self.options.get("zap_minutes", 5))), "-I"]
        if self._local_zap(script):
            return [script] + args
        network = ["--network", "host"]
        if _DOCKER_DESKTOP:
            network = []
            args[1] = _container_url(base_url)
        return [
            "docker", "run", "--rm", "--name", container, *network,
            "-v", f"{workdir}:/zap/wrk:rw", self._zap_image(), script,
        ] + args

    # Isolated so tests can monkeypatch it without launching ZAP.
    def _run_zap(self, base_url: str, active: bool) -> Dict[str, Any]:
        report = "zap-report.json"
        if not self._local_zap(_ZAP_FULL if active else _ZAP_BASELINE):
            docker = dast_env.check_docker(self._zap_image())
            if docker.state == dast_env.FAIL:
                raise NotReadyError(docker)
            if docker.state == dast_env.WARN:
                self.log.warning("%s", docker.message())
        container = f"nexus-zap-{uuid.uuid4().hex[:12]}"
        with tempfile.TemporaryDirectory(prefix="nexus-zap-") as tmp:
            workdir = Path(tmp)
            os.chmod(workdir, 0o777)  # the ZAP container runs as a non-root user
            cmd = self._zap_command(base_url, active, workdir, report, container)
            self.log.info("Running: %s", " ".join(cmd))
            try:
                proc = run_tool(
                    cmd, cwd=workdir, timeout=float(self.options.get("timeout", 3600)))
            except subprocess.TimeoutExpired:
                if cmd[0] == "docker":
                    # Only the docker command was stopped; the scan itself goes on.
                    run_tool(["docker", "rm", "-f", container], timeout=60)
                raise
            # ZAP exits non-zero when it finds warnings/failures; read the report regardless.
            for candidate in (workdir / report, Path("/zap/wrk") / report):
                if candidate.is_file():
                    text = candidate.read_text(encoding="utf-8")
                    if _container_url(base_url) in cmd:
                        # Back to the address in scope.yaml, or every result is dropped.
                        host = urlsplit(base_url).netloc.rpartition("@")[2]
                        seen = urlsplit(_container_url(base_url)).netloc
                        text = text.replace(seen, host)
                    return json.loads(text)
            raise RuntimeError(
                f"ZAP produced no report (exit {proc.returncode}): "
                f"{(proc.stderr or proc.stdout).strip()[-500:]}"
            )

    # ---- nuclei -------------------------------------------------------

    def _nuclei(self, target: Target, scope: Scope, base_url: str) -> List[Finding]:
        ready = self._check_nuclei()
        if ready.state == dast_env.FAIL:
            title = ("DAST dependency missing: nuclei" if ready.code == "nuclei_missing"
                     else "nuclei did not run")
            return [self._info(target, title, ready.message(), base_url, tool="nuclei")]
        notes: List[Finding] = []
        if ready.state == dast_env.WARN:  # it runs, but with a part of its checks
            notes = [self._info(target, "nuclei ran with incomplete templates",
                                ready.message(), base_url, tool="nuclei")]
        try:
            run = self._run_nuclei(base_url)
        except Exception as exc:  # noqa: BLE001
            return [self._info(target, "nuclei run failed", str(exc), base_url, tool="nuclei")]
        findings = parse_nuclei_jsonl(run.lines, target, scope, self.name)
        self.runs.append({"tool": "nuclei", "url": base_url, "findings": len(findings), **run.stats})
        self.log.info("nuclei: %s, %d finding(s)", run.stats or "no statistics", len(findings))
        problem = self._nuclei_problem(run)
        if problem:
            notes.append(self._info(target, *problem, base_url, tool="nuclei"))
        return notes + findings

    @staticmethod
    def _nuclei_problem(run: NucleiRun) -> Optional[Tuple[str, str]]:
        """Title and text if "no results" from this run would not mean "nothing found"."""
        templates, requests_, errors = (run.stats.get(k, 0) for k in ("templates", "requests", "errors"))
        if run.failure:
            return "nuclei did not finish", (
                f"{run.failure} It had loaded {templates} templates and sent {requests_} requests. "
                "Results found until then are kept.")
        if not run.stats:
            return "nuclei did not say what it checked", (
                "It ended without an error but printed no statistics, so it is not known whether any "
                "template ran.")
        if not templates or not requests_:
            return "nuclei checked nothing", (
                f"It ended without an error, but loaded {templates} templates and sent {requests_} requests.")
        if errors >= requests_ * _MANY_ERRORS:
            return "Most nuclei requests failed", (
                f"{errors} of {requests_} requests got no answer. The target was probably down or overloaded, "
                "so few or no results do not mean that it is safe. Lower the request rate and scan again.")
        return None

    def _check_nuclei(self) -> Check:
        return dast_env.check_nuclei(own_templates=bool(self.options.get("nuclei_templates")))

    def _nuclei_command(self, base_url: str) -> List[str]:
        cmd = [
            # Not -silent: that hides every error. Findings are on stdout, the rest on stderr.
            "nuclei", "-u", base_url, "-jsonl", "-no-color",
            "-stats-json", "-stats-interval", "60",  # how many templates and requests
            "-no-stdin",  # it would wait for more targets on an open stdin
            "-no-interactsh",            # no external OAST callbacks
            "-disable-update-check",
            # No denial of service, and none that ask other services on the internet
            # (profiles on websites, leaked keys and logins) instead of the target.
            # The second line is nuclei's own default list. It reads that from a file which is
            # missing when the templates did not come from its own download.
            "-etags", "dos,osint,token-spray,creds-stuffing,"
                      "local,fuzz,bruteforce,txt-service",
            # A few templates call an outside address. Their errors would make nuclei
            # drop the target and end with no results, which looks like a clean scan.
            "-no-mhe",
            "-rate-limit", str(int(self.options.get("nuclei_rate_limit", 50))),
        ]
        for tpl in _as_list(self.options.get("nuclei_templates")):
            cmd += ["-t", tpl]
        if self.options.get("nuclei_tags"):
            cmd += ["-tags", ",".join(_as_list(self.options["nuclei_tags"]))]
        if self.options.get("nuclei_severity"):
            cmd += ["-severity", ",".join(_as_list(self.options["nuclei_severity"]))]
        return cmd

    # Isolated so tests can monkeypatch it without launching nuclei.
    def _run_nuclei(self, base_url: str) -> NucleiRun:
        cmd = self._nuclei_command(base_url)
        self.log.info("Running: %s", " ".join(cmd))
        timeout = float(self.options.get("timeout", 3600))
        try:
            proc = run_tool(cmd, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            # What it found until then is as good as any other result.
            return NucleiRun(_text(exc.stdout).splitlines(), _nuclei_stats(_text(exc.stderr)),
                             f"Stopped after {timeout:.0f} seconds.")
        failure = ""
        if proc.returncode != 0:
            failure = _nuclei_errors(proc.stderr) or f"nuclei exited {proc.returncode}."
        return NucleiRun(proc.stdout.splitlines(), _nuclei_stats(proc.stderr), failure)

    # ---- helpers ------------------------------------------------------

    def _info(self, target: Target, title: str, description: str,
              location: Optional[str] = None, tool: Optional[str] = None) -> Finding:
        return Finding(
            title=title,
            severity=Severity.INFO,
            owasp_category=OwaspCategory.UNMAPPED,
            target=target.name,
            source_module=self.name,
            description=description,
            location=location,
            tags=["dast", "diagnostic"] + ([f"tool:{tool}"] if tool else []),
        )

