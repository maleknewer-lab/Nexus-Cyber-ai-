"""
SAST module — static analysis via semgrep.

Runs `semgrep` over the authorized target's local source code and maps every
result onto the unified :class:`~core.finding.Finding` schema (severity, OWASP
category, target, evidence, status).

Targets are Node.js web/mobile apps, so the default rule configs are the
JavaScript/TypeScript, Node.js and OWASP Top-10 registry packs. Override via
options (``configs``) or point at a local rules dir.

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

from core.finding import (
    Finding,
    FindingStatus,
    OwaspCategory,
    Severity,
)
from core.module_base import Module
from core.proc import run_tool
from core.scope import Scope, Target, TargetType

# Default semgrep registry configs, tuned for Node.js web apps.
_DEFAULT_CONFIGS = ["p/javascript", "p/typescript", "p/nodejs", "p/owasp-top-ten"]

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


def parse_semgrep_json(data: Dict[str, Any], target: Target, module_name: str = "sast") -> List[Finding]:
    """Convert semgrep JSON output into unified Findings."""
    findings: List[Finding] = []
    for result in data.get("results", []) or []:
        extra = result.get("extra", {}) or {}
        metadata = extra.get("metadata", {}) or {}
        start = result.get("start", {}) or {}
        path = result.get("path", "")
        line = start.get("line")
        location = f"{path}:{line}" if line else path

        references = []
        if metadata.get("references"):
            references = [str(r) for r in metadata["references"]]
        tags = [str(result.get("check_id", "semgrep-rule"))]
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
            title=extra.get("message", result.get("check_id", "semgrep finding")).strip()[:200],
            severity=_map_severity(result),
            owasp_category=_map_owasp(metadata),
            target=target.name,
            source_module=module_name,
            status=FindingStatus.OPEN,
            description=extra.get("message", "").strip(),
            evidence={
                "check_id": result.get("check_id"),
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

    def coverage(self, target: Target) -> Dict[str, List[str]]:
        return {"semgrep": list(self.options.get("configs", _DEFAULT_CONFIGS))}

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
        return findings

    # Isolated so tests can monkeypatch it without invoking the binary.
    def _run_semgrep(self, code_path: Path) -> Dict[str, Any]:
        configs = self.options.get("configs", _DEFAULT_CONFIGS)
        cmd = ["semgrep", "--json", "--quiet", "--no-git-ignore"]
        for cfg in configs:
            cmd += ["--config", cfg]
        cmd.append(str(code_path))
        self.log.info("Running: %s", " ".join(cmd))
        proc = run_tool(cmd, timeout=float(self.options.get("timeout", 600)))
        # semgrep exits non-zero when findings exist; parse stdout regardless.
        if not proc.stdout.strip():
            raise RuntimeError(proc.stderr.strip() or "semgrep produced no output")
        return json.loads(proc.stdout)

    def _info(self, target: Target, title: str, description: str, location=None) -> Finding:
        return Finding(
            title=title,
            severity=Severity.INFO,
            owasp_category=OwaspCategory.UNMAPPED,
            target=target.name,
            source_module=self.name,
            description=description,
            location=location,
            tags=["sast", "diagnostic"],
        )
