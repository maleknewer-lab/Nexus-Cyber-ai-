"""
SCA module — dependency scanning for known-vulnerable components (OWASP A06).

Scans the dependency manifests under the authorized target's ``code_path`` and
maps every known-vulnerable package onto the unified
:class:`~core.finding.Finding` schema (always ``A06 Vulnerable and Outdated
Components``).

Two backends, used when installed (both by default):

* **npm audit** — for each ``package.json`` found (``node_modules`` skipped).
  The manifest and lockfile are copied to a temporary directory, so the target
  checkout is never modified. If the project has no lockfile (e.g. Juice Shop
  ships with ``package-lock=false``), one is generated there with
  ``npm install --package-lock-only --ignore-scripts`` — no install scripts run.
* **osv-scanner** — Google's OSV database; reads npm/yarn/pnpm lockfiles and
  other ecosystems, which suits non-Node targets later.

Duplicate advisories reported by both tools for the same package are merged.

Safety
------
* Reads code only and never contacts the target. The tools do query their
  public advisory databases (npm registry / api.osv.dev).
* Operates only on ``target.code_path`` declared in scope.yaml.
* Degrades gracefully to an informational diagnostic finding when a tool is
  missing or fails.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from core.finding import Finding, FindingStatus, OwaspCategory, Severity
from core.module_base import Module
from core.proc import run_tool
from core.scope import Scope, Target, TargetType

_NPM_SEVERITY = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "moderate": Severity.MEDIUM,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}

_LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json")
_SKIP_DIRS = {"node_modules", ".git", "bower_components"}

_CODE_FILES = (".js", ".ts", ".mjs", ".cjs", ".mts", ".cts", ".jsx", ".tsx", ".vue", ".svelte")
# require('x/y'), import ... from 'x', import 'x', import('x'): "x", or "@scope/x"
_LOADED = re.compile(r"(?:\brequire\s*\(|\bfrom|\bimport\s*\(?)\s*['\"]((?:@[\w.-]+/)?[\w.-]+)")

#: On packages that are installed for development only. None: the tool does not say.
DEV_TAG = "dev-dependency"
_USED_IN = {True: "development", False: "production"}


def _severity_from_cvss(score: Optional[float]) -> Severity:
    if score is None:
        return Severity.MEDIUM
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0:
        return Severity.LOW
    return Severity.INFO


def _float(value) -> Optional[float]:
    try:
        return float(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _advisory_id(url: str) -> Optional[str]:
    """``https://github.com/advisories/GHSA-xxxx`` -> ``GHSA-xxxx``."""
    tail = (url or "").rstrip("/").rsplit("/", 1)[-1]
    return tail if tail.upper().startswith(("GHSA-", "CVE-")) else None


def _finding(target: Target, module_name: str, package: str, version: Optional[str],
             advisory: str, title: str, severity: Severity, manifest: str,
             ids: List[str], cwes: List[str], references: List[str],
             cvss: Optional[float], fix: Optional[str], tool: str,
             description: str = "", dev: Optional[bool] = None, direct: Optional[bool] = None,
             comes_with: Optional[List[str]] = None) -> Finding:
    pkg = f"{package}@{version}" if version else package
    return Finding(
        title=f"{package}: {title}"[:200],
        severity=severity,
        owasp_category=OwaspCategory.A06_VULNERABLE_COMPONENTS,
        target=target.name,
        source_module=module_name,
        status=FindingStatus.OPEN,
        description=description or f"Known vulnerability {advisory} in dependency {pkg}.",
        evidence={
            "tool": tool,
            "check_id": advisory,
            "package": package,
            "version": version,
            "manifest": manifest,
            "fix": fix,
            "used_in": _USED_IN.get(dev),
            # Named in package.json; if not, which of the packages named there bring it in.
            "direct": direct,
            "comes_with": comes_with or [],
        },
        location=f"{manifest} ({pkg})",
        remediation=fix,
        references=references,
        cvss_score=cvss,
        tags=["sca", advisory] + [i for i in ids if i != advisory] + cwes + ([DEV_TAG] if dev else []),
    )


# ---------------------------------------------------------------------------
# Parsers — pure functions, unit-tested with canned tool output.
# ---------------------------------------------------------------------------

def parse_npm_audit_json(data: Dict[str, Any], target: Target, manifest: str = "package.json",
                         module_name: str = "sca") -> List[Finding]:
    """Map ``npm audit --json`` (report v2, npm >= 7) to Findings.

    Only advisory objects are reported; entries whose ``via`` is just another
    package name are transitive effects already reported at their source.
    """
    findings: List[Finding] = []
    known = data.get("vulnerabilities") or {}
    for pkg_name, vuln in (data.get("vulnerabilities") or {}).items():
        fix = vuln.get("fixAvailable")
        if isinstance(fix, dict):
            fix_text = f"Upgrade to {fix.get('name')}@{fix.get('version')}" + (
                " (semver-major)" if fix.get("isSemVerMajor") else "")
        elif fix is True:
            fix_text = "Run `npm audit fix`."
        else:
            fix_text = None
        for via in vuln.get("via", []) or []:
            if not isinstance(via, dict):
                continue
            url = str(via.get("url", ""))
            advisory = _advisory_id(url) or f"npm-{via.get('source', 'advisory')}"
            cvss = _float((via.get("cvss") or {}).get("score")) or None
            findings.append(_finding(
                target, module_name,
                package=str(via.get("name") or pkg_name),
                version=None,
                advisory=advisory,
                title=str(via.get("title") or advisory),
                severity=_NPM_SEVERITY.get(str(via.get("severity", "")).lower(),
                                           _severity_from_cvss(cvss)),
                manifest=manifest,
                ids=[advisory],
                cwes=[str(c) for c in via.get("cwe", []) or []],
                references=[url] if url else [],
                cvss=cvss,
                fix=fix_text,
                tool="npm-audit",
                description=f"{via.get('title', '')} — affected range {via.get('range', '?')}.".strip(" —"),
                dev=vuln.get("dev"),
                direct=vuln.get("isDirect"),
                comes_with=[] if vuln.get("isDirect") else _brought_in_by(known, pkg_name),
            ))
    return findings


def _brought_in_by(vulnerabilities: Dict[str, Any], package: str) -> List[str]:
    """The packages of package.json that need ``package``, directly or through others."""
    found, seen, queue = set(), {package}, [package]
    while queue:
        for name in (vulnerabilities.get(queue.pop()) or {}).get("effects") or []:
            if name in seen:
                continue
            seen.add(name)
            if (vulnerabilities.get(name) or {}).get("isDirect"):
                found.add(name)
            queue.append(name)
    return sorted(found)


def parse_osv_json(data: Dict[str, Any], target: Target, root: Optional[Path] = None,
                   module_name: str = "sca") -> List[Finding]:
    """Map ``osv-scanner --format json`` output to Findings."""
    findings: List[Finding] = []
    for result in data.get("results", []) or []:
        source = str((result.get("source") or {}).get("path", ""))
        manifest = source
        if root is not None and source:
            try:
                manifest = str(Path(source).resolve().relative_to(root.resolve()))
            except ValueError:
                manifest = source
        for pkg in result.get("packages", []) or []:
            info = pkg.get("package", {}) or {}
            groups = pkg.get("dependency_groups")
            # Without a group it is a production package, but only npm lockfiles are sure to say.
            dev = set(groups) == {"dev"} if groups else (False if source.endswith(_LOCKFILES) else None)
            # Per-group max CVSS score, keyed by every id in the group.
            group_score: Dict[str, float] = {}
            for group in pkg.get("groups", []) or []:
                score = _float(group.get("max_severity"))
                for gid in group.get("ids", []) or []:
                    if score is not None:
                        group_score[gid] = score
            for vuln in pkg.get("vulnerabilities", []) or []:
                vid = str(vuln.get("id", "OSV"))
                aliases = [str(a) for a in vuln.get("aliases", []) or []]
                db_sev = str((vuln.get("database_specific") or {}).get("severity", "")).lower()
                cvss = group_score.get(vid)
                severity = _NPM_SEVERITY.get(db_sev) or _severity_from_cvss(cvss)
                cwes = [str(c) for c in (vuln.get("database_specific") or {}).get("cwe_ids", []) or []]
                findings.append(_finding(
                    target, module_name,
                    package=str(info.get("name", "?")),
                    version=info.get("version"),
                    advisory=vid,
                    title=str(vuln.get("summary") or vid),
                    severity=severity,
                    manifest=manifest or "lockfile",
                    ids=[vid] + aliases,
                    cwes=cwes,
                    references=[str(r.get("url")) for r in vuln.get("references", []) or [] if r.get("url")][:10],
                    cvss=cvss,
                    fix=None,
                    tool="osv-scanner",
                    description=str(vuln.get("details") or vuln.get("summary") or "")[:2000],
                    dev=dev,
                ))
    return findings


def mark_dev_packages(data: Dict[str, Any], lockfile: Path) -> None:
    """Note in npm's report which packages the lockfile installs for development only."""
    try:
        packages = json.loads(lockfile.read_text(encoding="utf-8")).get("packages") or {}
    except (OSError, ValueError, AttributeError):
        return
    for vuln in (data.get("vulnerabilities") or {}).values():
        nodes = [packages.get(n) for n in vuln.get("nodes") or []]
        if nodes and all(isinstance(n, dict) for n in nodes):
            vuln["dev"] = all(n.get("dev") is True for n in nodes)


def merge_duplicates(findings: Iterable[Finding]) -> List[Finding]:
    """Merge the same advisory on the same package reported by several tools.

    Two findings match when they share the package and any advisory id/alias
    (e.g. npm's GHSA id and OSV's GHSA id with CVE alias).
    """
    out: List[Finding] = []
    index: Dict[Tuple[str, str], Finding] = {}
    for f in findings:
        pkg = str(f.evidence.get("package"))
        ids = {t for t in f.tags if t.upper().startswith(("GHSA-", "CVE-", "NPM-", "OSV-"))}
        ids.add(str(f.evidence.get("check_id")))
        existing = next((index[(pkg, i)] for i in ids if (pkg, i) in index), None)
        if existing is None:
            out.append(f)
            for i in ids:
                index[(pkg, i)] = f
            continue
        existing.tags = sorted(set(existing.tags) | set(f.tags))
        uses = {existing.evidence.get("used_in"), f.evidence.get("used_in")} - {None}
        existing.evidence["used_in"] = "production" if "production" in uses else next(iter(uses), None)
        if "production" in uses:
            existing.tags = [t for t in existing.tags if t != DEV_TAG]
        existing.references = sorted(set(existing.references) | set(f.references))
        tools = set(str(existing.evidence.get("tool", "")).split("+")) | {str(f.evidence.get("tool"))}
        existing.evidence["tool"] = "+".join(sorted(t for t in tools if t))
        for key in ("direct", "fix"):
            if existing.evidence.get(key) is None:
                existing.evidence[key] = f.evidence.get(key)
        existing.evidence["comes_with"] = sorted({*(existing.evidence.get("comes_with") or []),
                                                  *(f.evidence.get("comes_with") or [])})
        existing.evidence["version"] = existing.evidence.get("version") or f.evidence.get("version")
        if f.severity.rank > existing.severity.rank:
            existing.severity = f.severity
        if existing.cvss_score is None:
            existing.cvss_score = f.cvss_score
        for i in ids:
            index[(pkg, i)] = existing
    return out


def mark_imported(findings: Iterable[Finding], root: Path) -> None:
    """
    Note on packages of package.json whether a source file loads them by name. "No" is a
    hint and not proof: a package can also be used by a command or named in a setting.
    """
    direct = [f for f in findings if f.evidence.get("direct")]
    if not direct:
        return
    loaded = set()
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and d not in ("dist", "build", ".next")]
        for name in files:
            if not name.endswith(_CODE_FILES):
                continue
            path = Path(folder) / name
            try:
                if path.stat().st_size <= 1_000_000:
                    loaded |= set(_LOADED.findall(path.read_text(encoding="utf-8", errors="replace")))
            except OSError:
                continue
    for f in direct:
        f.evidence["imported"] = f.evidence["package"] in loaded


def find_manifests(root: Path) -> List[Path]:
    """All ``package.json`` files under ``root``, skipping node_modules/.git."""
    if root.is_file():
        return [root] if root.name == "package.json" else []
    found: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        if "package.json" in filenames:
            found.append(Path(dirpath) / "package.json")
    return found


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------

class ScaModule(Module):
    """
    Options
    -------
    tools:             subset of ``["npm-audit", "osv-scanner"]`` (default: both).
    generate_lockfile: create a lockfile in a temp dir when missing (default True).
    timeout:           per-command timeout in seconds, default 600.
    """

    name = "sca"
    supported_types = (TargetType.WEB, TargetType.MOBILE)

    def coverage(self, target: Target) -> Dict[str, List[str]]:
        return {t.lower(): [] for t in self.options.get("tools", ["npm-audit", "osv-scanner"])}

    def run(self, target: Target, scope: Scope) -> List[Finding]:
        if not target.code_path:
            return [self._info(target, "SCA skipped: no code_path",
                               f"Target {target.name!r} has no `code_path` in scope.yaml.")]
        root = Path(target.code_path)
        if not root.exists():
            return [self._info(target, "SCA skipped: code_path not found",
                               f"code_path {root} does not exist on this machine.", str(root))]

        tools = [t.lower() for t in self.options.get("tools", ["npm-audit", "osv-scanner"])]
        findings: List[Finding] = []
        ran_any = False

        if "npm-audit" in tools:
            if shutil.which("npm") is None:
                findings.append(self._info(target, "SCA dependency missing: npm",
                                           "Install Node.js/npm to run npm audit.", tool="npm-audit"))
            else:
                for manifest in find_manifests(root):
                    rel = str(manifest.relative_to(root)) if manifest != root else manifest.name
                    try:
                        data = self._run_npm_audit(manifest.parent)
                    except Exception as exc:  # noqa: BLE001
                        findings.append(self._info(target, "npm audit failed", str(exc), rel,
                                                   tool="npm-audit"))
                        continue
                    ran_any = True
                    findings.extend(parse_npm_audit_json(data, target, rel, self.name))

        if "osv-scanner" in tools:
            if shutil.which("osv-scanner") is None:
                findings.append(self._info(
                    target, "SCA dependency missing: osv-scanner",
                    "Install osv-scanner: https://google.github.io/osv-scanner/installation/",
                    tool="osv-scanner"))
            else:
                try:
                    data = self._run_osv(root)
                    ran_any = True
                    findings.extend(parse_osv_json(data, target, root, self.name))
                except Exception as exc:  # noqa: BLE001
                    findings.append(self._info(target, "osv-scanner failed", str(exc), str(root),
                                               tool="osv-scanner"))

        vulns = [f for f in findings if "diagnostic" not in f.tags]
        diagnostics = [f for f in findings if "diagnostic" in f.tags]
        if not ran_any and not diagnostics:
            diagnostics.append(self._info(target, "SCA found no manifests",
                                          f"No package.json found under {root}.", str(root)))
        merged = merge_duplicates(vulns)
        mark_imported(merged, root)
        return merged + diagnostics

    # ---- tool runners (isolated so tests can monkeypatch them) ---------

    def _run_npm_audit(self, project_dir: Path) -> Dict[str, Any]:
        timeout = float(self.options.get("timeout", 600))
        with tempfile.TemporaryDirectory(prefix="nexus-sca-") as tmp:
            work = Path(tmp)
            shutil.copy2(project_dir / "package.json", work / "package.json")
            has_lock = False
            for lock in _LOCKFILES:
                if (project_dir / lock).is_file():
                    shutil.copy2(project_dir / lock, work / lock)
                    has_lock = True
            if not has_lock:
                if not self.options.get("generate_lockfile", True):
                    raise RuntimeError(f"No lockfile in {project_dir} and generate_lockfile is off.")
                gen = ["npm", "install", "--package-lock-only", "--ignore-scripts",
                       "--no-audit", "--no-fund", "--package-lock=true", "--legacy-peer-deps"]
                self.log.info("Generating lockfile for %s: %s", project_dir, " ".join(gen))
                proc = run_tool(gen, cwd=work, timeout=timeout)
                if not (work / "package-lock.json").is_file():
                    raise RuntimeError(
                        "could not generate a lockfile: " + (proc.stderr or proc.stdout).strip()[-500:])
            cmd = ["npm", "audit", "--json"]
            self.log.info("Running: %s (in %s)", " ".join(cmd), project_dir)
            proc = run_tool(cmd, cwd=work, timeout=timeout)
            # npm audit exits 1 when vulnerabilities exist; parse stdout regardless.
            if not proc.stdout.strip():
                raise RuntimeError(proc.stderr.strip()[-500:] or "npm audit produced no output")
            data = json.loads(proc.stdout)
            if "error" in data and "vulnerabilities" not in data:
                raise RuntimeError(str(data["error"].get("summary", data["error"]))[:500])
            # npm reads npm-shrinkwrap.json first.
            lock = next((work / n for n in reversed(_LOCKFILES) if (work / n).is_file()), None)
            if lock is not None:
                mark_dev_packages(data, lock)
            return data

    def _run_osv(self, root: Path) -> Dict[str, Any]:
        cmd = ["osv-scanner", "scan", "source", "--format", "json", "-r", str(root)]
        self.log.info("Running: %s", " ".join(cmd))
        proc = run_tool(cmd, timeout=float(self.options.get("timeout", 600)))
        # Exit 1 = vulnerabilities found; 128 = no packages found.
        if proc.returncode == 128:
            return {"results": []}
        if not proc.stdout.strip():
            raise RuntimeError(proc.stderr.strip()[-500:] or f"osv-scanner exited {proc.returncode}")
        return json.loads(proc.stdout)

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
            tags=["sca", "diagnostic"] + ([f"tool:{tool}"] if tool else []),
        )
