"""
SAST module — static analysis via semgrep.

Runs `semgrep` over the authorized target's local source code and maps every
result onto the unified :class:`~core.finding.Finding` schema (severity, OWASP
category, target, evidence, status).

Targets are Node.js web/mobile apps, so the default rule configs are this
project's own rules (``rules/nodejs``, called ``nexus-nodejs``) plus the
JavaScript/TypeScript, Node.js and OWASP Top-10 registry packs. Override via
options (``configs``) or point at a local rules dir. The registry needs access
to semgrep.dev; without it the local rules still run and the missing packs are
reported as a gap.

Safety
------
* Operates **only** on ``target.code_path`` declared in scope.yaml — a path you
  own. The orchestrator authorizes the target first; this module also verifies
  the path exists before invoking semgrep.
* Static analysis reads code only; it never connects to a running target.
* Degrades gracefully: if the ``semgrep`` binary is missing it records an
  informational finding instead of crashing.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

from core.finding import (
    Finding,
    FindingStatus,
    OwaspCategory,
    Severity,
)
from core.module_base import Module
from core.proc import run_tool
from core.scope import Scope, Target, TargetType

#: Name of the bundled rules. Scan history stores it instead of their path, which
#: differs between installations.
BUNDLED = "nexus-nodejs"
_BUNDLED_DIR = Path(__file__).resolve().parent.parent / "rules" / "nodejs"

# Default configs: the bundled rules and registry packs for Node.js web apps.
_DEFAULT_CONFIGS = [BUNDLED, "p/javascript", "p/typescript", "p/nodejs", "p/owasp-top-ten"]

_REGISTRY = re.compile(r"(?:[prs]/|https?://|auto$)")
_REGISTRY_URL = "https://semgrep.dev/c/p/javascript"

# Both report the same line when the variable holds request data; keep the exact one.
_SUPERSEDED_BY = {"nexus-sql-string-building": "nexus-sql-injection"}

# semgrep ERROR/WARNING/INFO -> our Severity.
_SEVERITY_MAP = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
}

# Map an "A0X" OWASP prefix (from semgrep metadata) to our enum.
_OWASP_PREFIX = {
    "A01": OwaspCategory.A01_BROKEN_ACCESS_CONTROL,
    "A02": OwaspCategory.A02_CRYPTOGRAPHIC_FAILURES,
    "A03": OwaspCategory.A03_INJECTION,
    "A04": OwaspCategory.A04_INSECURE_DESIGN,
    "A05": OwaspCategory.A05_SECURITY_MISCONFIGURATION,
    "A06": OwaspCategory.A06_VULNERABLE_COMPONENTS,
    "A07": OwaspCategory.A07_AUTH_FAILURES,
    "A08": OwaspCategory.A08_INTEGRITY_FAILURES,
    "A09": OwaspCategory.A09_LOGGING_FAILURES,
    "A10": OwaspCategory.A10_SSRF,
}


def _map_owasp(metadata: Dict[str, Any]) -> OwaspCategory:
    """Best-effort OWASP mapping from semgrep rule metadata."""
    owasp = metadata.get("owasp")
    values = owasp if isinstance(owasp, list) else [owasp] if owasp else []
    for value in values:
        token = str(value).upper().replace(" ", "")
        # Accept "A03:2021-INJECTION", "A3:INJECTION", "A03" ...
        for prefix, category in _OWASP_PREFIX.items():
            short = "A" + prefix[1:].lstrip("0")  # "A01" -> "A1"
            if token.startswith(prefix) or token.startswith(short + ":") or token == short:
                return category
    return OwaspCategory.UNMAPPED


def _map_severity(result: Dict[str, Any]) -> Severity:
    raw = str(result.get("extra", {}).get("severity", "WARNING")).upper()
    return _SEVERITY_MAP.get(raw, Severity.MEDIUM)


# Rules about secrets in code. Their snippet is masked: findings end up in
# reports and in the scan history.
_SECRET_CWE = re.compile(r"CWE-(?:259|321|522|798)\b", re.IGNORECASE)
_STRING_BODY = re.compile(r"""(["'`])(?:\\.|(?!\1).)+\1""", re.DOTALL)
# What semgrep prints instead of the code when it is not logged in.
_NO_CODE = "requires login"


def _matched_code(result: Dict[str, Any]) -> str:
    """The matched source lines, read from the file when semgrep withholds them."""
    code = str(result.get("extra", {}).get("lines") or "").strip()
    if code and code != _NO_CODE:
        return code
    first = (result.get("start") or {}).get("line")
    last = (result.get("end") or {}).get("line") or first
    if not first:
        return ""
    try:
        lines = Path(result.get("path", "")).read_text(encoding="utf-8", errors="replace").split("\n")
    except OSError:
        return ""
    return "\n".join(lines[first - 1:last]).strip()


def _relative_path(path: str, root: Optional[str]) -> str:
    """``path`` relative to the scanned folder, so moving the project changes nothing."""
    if root:
        try:
            return Path(path).resolve().relative_to(Path(root).resolve()).as_posix()
        except (OSError, ValueError):
            pass
    return path.replace("\\", "/")


def _rule_id(result: Dict[str, Any]) -> str:
    """semgrep puts the rules folder before the id; our own rules go by the bare id."""
    full = str(result.get("check_id") or "semgrep-rule")
    short = full.rsplit(".", 1)[-1]
    return short if short.startswith("nexus-") else full


def parse_semgrep_json(data: Dict[str, Any], target: Target, module_name: str = "sast") -> List[Finding]:
    """Convert semgrep JSON output into unified Findings."""
    findings: List[Finding] = []
    results = data.get("results", []) or []
    reported = {(_rule_id(r), r.get("path"), (r.get("start") or {}).get("line")) for r in results}
    for result in results:
        rule = _rule_id(result)
        if (_SUPERSEDED_BY.get(rule), result.get("path"), (result.get("start") or {}).get("line")) in reported:
            continue
        extra = result.get("extra", {}) or {}
        metadata = extra.get("metadata", {}) or {}
        start = result.get("start", {}) or {}
        path = result.get("path", "")
        line = start.get("line")
        location = f"{path}:{line}" if line else path

        references = []
        if metadata.get("references"):
            references = [str(r) for r in metadata["references"]]
        tags = [rule]
        for key in ("cwe", "owasp"):
            val = metadata.get(key)
            if isinstance(val, list):
                tags.extend(str(v) for v in val)
            elif val:
                tags.append(str(val))

        code = _matched_code(result)
        # Identifies the code across scans, whatever its line or indentation.
        code_hash = hashlib.sha256(" ".join(code.split()).encode("utf-8")).hexdigest()[:16] if code else None
        if any(_SECRET_CWE.search(t) for t in tags):
            code = _STRING_BODY.sub(r"\1***\1", code)

        findings.append(Finding(
            title=extra.get("message", rule).strip()[:200],
            severity=_map_severity(result),
            owasp_category=_map_owasp(metadata),
            target=target.name,
            source_module=module_name,
            status=FindingStatus.OPEN,
            description=extra.get("message", "").strip(),
            evidence={
                "check_id": rule,
                "path": _relative_path(path, target.code_path),
                "code": code[:500],
                "code_hash": code_hash,
                "confidence": metadata.get("confidence"),
            },
            location=location,
            remediation=metadata.get("fix") or extra.get("fix"),
            references=references,
            tags=tags,
        ))
    return findings


class SastModule(Module):
    name = "sast"
    supported_types = (TargetType.WEB, TargetType.MOBILE)

    def __init__(self, options: dict | None = None) -> None:
        super().__init__(options)
        self._skipped: List[str] = []  # configs the last run could not load

    def coverage(self, target: Target) -> Dict[str, List[str]]:
        return {"semgrep": [c for c in self._configs() if c not in self._skipped]}

    def _configs(self) -> List[str]:
        return list(self.options.get("configs", _DEFAULT_CONFIGS))

    def run(self, target: Target, scope: Scope) -> List[Finding]:
        if not target.code_path:
            return [self._info(
                target,
                "SAST skipped: no code_path",
                f"Target {target.name!r} has no `code_path` in scope.yaml, so "
                "static analysis was skipped.",
            )]

        code_path = Path(target.code_path)
        if not code_path.exists():
            return [self._info(
                target,
                "SAST skipped: code_path not found",
                f"code_path {code_path} does not exist on this machine.",
                location=str(code_path),
            )]

        if shutil.which("semgrep") is None:
            return [self._info(
                target,
                "SAST dependency missing: semgrep",
                "The semgrep binary is not installed. Install it: pip install semgrep",
            )]

        self._skipped = []
        try:
            data = self._run_semgrep(code_path)
        except Exception as exc:  # noqa: BLE001
            return [self._info(
                target, "semgrep run failed", str(exc), location=str(code_path),
            )]
        findings = parse_semgrep_json(data, target, self.name)
        # E.g. an invalid rule file: semgrep then reports no results at all,
        # which must not look like clean code.
        errors = [e for e in data.get("errors") or [] if e.get("level") == "error"]
        if errors:
            findings.append(self._info(
                target, "semgrep reported errors",
                "; ".join(str(e.get("message") or e.get("long_msg") or e.get("type")) for e in errors)[:1000],
                location=str(code_path),
            ))
        if self._skipped:
            only = len(self._skipped) == len(self._configs())
            findings.append(self._info(
                target, "semgrep registry rules not loaded",
                f"{', '.join(self._skipped)}: semgrep.dev could not be reached. "
                + ("No rules were run." if only else "The other rules were run."),
                # "registry" is no coverage key: the rules that did run still count.
                tool="semgrep" if only else "registry",
            ))
        return findings

    # Isolated so tests can monkeypatch it without invoking the binary.
    def _run_semgrep(self, code_path: Path) -> Dict[str, Any]:
        """
        Local rules and registry packs run separately: semgrep stops completely
        when it cannot load one of its configs.
        """
        configs = self._configs()
        registry = [c for c in configs if _REGISTRY.match(c)]
        local = [str(_BUNDLED_DIR) if c == BUNDLED else c for c in configs if c not in registry]
        if registry and not self._registry_reachable():
            self._skipped, registry = registry, []
        data: Dict[str, Any] = {"results": [], "errors": []}
        for group in filter(None, (local, registry)):
            part = self._semgrep(code_path, group)
            data["results"] += part.get("results") or []
            data["errors"] += part.get("errors") or []
        return data

    def _registry_reachable(self) -> bool:
        # semgrep itself retries for minutes before it gives up.
        try:
            with requests.get(_REGISTRY_URL, timeout=10, stream=True) as res:
                return res.ok
        except requests.RequestException:
            return False

    def _semgrep(self, code_path: Path, configs: List[str]) -> Dict[str, Any]:
        cmd = ["semgrep", "--json", "--quiet", "--no-git-ignore", "--disable-version-check"]
        for cfg in configs:
            cmd += ["--config", cfg]
        cmd.append(str(code_path))
        self.log.info("Running: %s", " ".join(cmd))
        proc = run_tool(cmd, timeout=float(self.options.get("timeout", 600)))
        # semgrep exits non-zero when findings exist; parse stdout regardless.
        if not proc.stdout.strip():
            raise RuntimeError(proc.stderr.strip() or "semgrep produced no output")
        try:
            return json.loads(proc.stdout)
        except ValueError as exc:
            # A crashed semgrep can print something else; its reason is on stderr.
            reason = (proc.stderr.strip() or proc.stdout.strip())[-500:]
            raise RuntimeError(f"semgrep exited {proc.returncode}: {reason}") from exc

    def _info(self, target: Target, title: str, description: str, location=None, tool=None) -> Finding:
        return Finding(
            title=title,
            severity=Severity.INFO,
            owasp_category=OwaspCategory.UNMAPPED,
            target=target.name,
            source_module=self.name,
            description=description,
            location=location,
            tags=["sast", "diagnostic"] + ([f"tool:{tool}"] if tool else []),
        )
