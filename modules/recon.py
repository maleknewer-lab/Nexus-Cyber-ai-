"""
Recon module — passive/light information gathering.

For **web** targets it fetches the authorized base URL(s) with ``requests`` and
derives:
  * technology fingerprint (``Server`` / ``X-Powered-By`` headers),
  * missing security headers (reported as low/info findings),
  * presence of ``robots.txt`` and any paths it discloses.

For **network** targets it runs an nmap TCP scan (via ``python-nmap``) over the
authorized hosts to enumerate open ports and service banners.

Safety
------
* ``scapy`` is deliberately **not** used, so no raw sockets and no root.
* Every single connection is preceded by ``scope.authorize(target.name, host)``
  — a host/URL that is not explicitly in scope raises ``ScopeError`` and nothing
  is contacted.
* Scans are read-only reconnaissance: no exploitation, no mutating requests.

This module gracefully degrades: if the ``nmap`` binary or optional libraries
are missing, it records an informational finding instead of crashing.
"""

from __future__ import annotations

from typing import Dict, List
from urllib.parse import urlparse

from core.finding import (
    Finding,
    FindingStatus,
    OwaspCategory,
    Severity,
)
from core.module_base import Module
from core.scope import Scope, ScopeError, Target, TargetType

# Security headers we expect a hardened web app to send. Missing ones are
# reported as misconfigurations (A05).
_SECURITY_HEADERS = {
    "content-security-policy": Severity.MEDIUM,
    "strict-transport-security": Severity.MEDIUM,
    "x-content-type-options": Severity.LOW,
    "x-frame-options": Severity.LOW,
    "referrer-policy": Severity.INFO,
}

# Common nmap port set for a light default scan (top web/service ports).
_DEFAULT_PORTS = "22,80,443,3000,3306,5432,6379,8000,8080,8443,27017"


class ReconModule(Module):
    name = "recon"
    supported_types = (TargetType.WEB, TargetType.NETWORK)

    def run(self, target: Target, scope: Scope) -> List[Finding]:
        findings: List[Finding] = []
        if target.type == TargetType.WEB:
            findings.extend(self._recon_web(target, scope))
        elif target.type == TargetType.NETWORK:
            findings.extend(self._recon_network(target, scope))
        return findings

    # ---- web ----------------------------------------------------------

    def _recon_web(self, target: Target, scope: Scope) -> List[Finding]:
        findings: List[Finding] = []
        try:
            import requests
        except ImportError:
            return [self._tool_missing(target, "requests", "pip install requests")]

        timeout = float(self.options.get("timeout", 10))
        for base_url in target.urls:
            # Fail-closed: confirm this exact URL is authorized before connecting.
            try:
                scope.authorize(target.name, base_url)
            except ScopeError:
                self.log.warning("Skipping unauthorized URL %s", base_url)
                continue

            try:
                resp = requests.get(
                    base_url,
                    timeout=timeout,
                    allow_redirects=True,
                    headers={"User-Agent": "nexus-recon/0.1 (owned-asset scan)"},
                )
            except Exception as exc:  # noqa: BLE001
                findings.append(self._info(
                    target, f"Could not reach {base_url}",
                    f"Recon request failed: {exc}", location=base_url,
                ))
                continue

            headers = {k.lower(): v for k, v in resp.headers.items()}

            # Technology fingerprint.
            tech = {k: headers[k] for k in ("server", "x-powered-by") if k in headers}
            if tech:
                findings.append(Finding(
                    title="Technology fingerprint disclosed",
                    severity=Severity.INFO,
                    owasp_category=OwaspCategory.A05_SECURITY_MISCONFIGURATION,
                    target=target.name,
                    source_module=self.name,
                    status=FindingStatus.OPEN,
                    description="Server/framework banners were disclosed in HTTP response headers.",
                    evidence={"headers": tech, "status_code": resp.status_code},
                    location=base_url,
                    remediation="Suppress or genericise Server / X-Powered-By headers.",
                    tags=["recon", "fingerprint"],
                ))

            # Missing security headers.
            for header, sev in _SECURITY_HEADERS.items():
                if header not in headers:
                    findings.append(Finding(
                        title=f"Missing security header: {header}",
                        severity=sev,
                        owasp_category=OwaspCategory.A05_SECURITY_MISCONFIGURATION,
                        target=target.name,
                        source_module=self.name,
                        description=f"Response from {base_url} does not set the {header} header.",
                        evidence={"status_code": resp.status_code},
                        location=base_url,
                        remediation=f"Set the {header} response header.",
                        tags=["recon", "headers", "A05"],
                    ))

            # robots.txt endpoint discovery.
            findings.extend(self._check_robots(target, scope, base_url, requests, timeout))

        return findings

    def _check_robots(self, target, scope, base_url, requests, timeout) -> List[Finding]:
        robots_url = base_url.rstrip("/") + "/robots.txt"
        try:
            scope.authorize(target.name, robots_url)
        except ScopeError:
            return []
        try:
            r = requests.get(robots_url, timeout=timeout)
        except Exception:  # noqa: BLE001
            return []
        if r.status_code != 200 or "disallow" not in r.text.lower():
            return []
        paths = [
            line.split(":", 1)[1].strip()
            for line in r.text.splitlines()
            if line.lower().startswith("disallow") and ":" in line
        ]
        return [Finding(
            title="robots.txt discloses paths",
            severity=Severity.INFO,
            owasp_category=OwaspCategory.UNMAPPED,
            target=target.name,
            source_module=self.name,
            description="robots.txt lists Disallow entries that reveal application paths.",
            evidence={"disallow": [p for p in paths if p]},
            location=robots_url,
            tags=["recon", "endpoints"],
        )]

    # ---- network ------------------------------------------------------

    def _recon_network(self, target: Target, scope: Scope) -> List[Finding]:
        findings: List[Finding] = []
        try:
            import nmap
        except ImportError:
            return [self._tool_missing(
                target, "python-nmap",
                "pip install python-nmap (and install the nmap binary)",
            )]

        ports = str(self.options.get("ports", _DEFAULT_PORTS))
        scanner = nmap.PortScanner()

        for host in target.hosts:
            try:
                scope.authorize(target.name, host)
            except ScopeError:
                self.log.warning("Skipping unauthorized host %s", host)
                continue

            try:
                # -sT connect scan, -Pn skip host discovery; no root needed.
                scanner.scan(hosts=host, ports=ports, arguments="-sT -Pn -T3")
            except Exception as exc:  # noqa: BLE001
                findings.append(self._info(
                    target, f"nmap scan failed for {host}", str(exc), location=host,
                ))
                continue

            for scanned_host in scanner.all_hosts():
                for proto in scanner[scanned_host].all_protocols():
                    for port, meta in sorted(scanner[scanned_host][proto].items()):
                        if meta.get("state") != "open":
                            continue
                        findings.append(Finding(
                            title=f"Open port {port}/{proto} on {scanned_host}",
                            severity=Severity.INFO,
                            owasp_category=OwaspCategory.A05_SECURITY_MISCONFIGURATION,
                            target=target.name,
                            source_module=self.name,
                            description=(
                                f"Port {port}/{proto} is open "
                                f"(service: {meta.get('name', 'unknown')})."
                            ),
                            evidence={
                                "port": port,
                                "protocol": proto,
                                "service": meta.get("name"),
                                "product": meta.get("product"),
                                "version": meta.get("version"),
                            },
                            location=f"{scanned_host}:{port}",
                            tags=["recon", "portscan"],
                        ))
        return findings

    # ---- helpers ------------------------------------------------------

    def coverage(self, target: Target) -> Dict[str, List[str]]:
        ports = [f"ports:{self.options.get('ports', _DEFAULT_PORTS)}"] if target.type == TargetType.NETWORK else []
        return {self.name: [*target.urls, *target.hosts, *ports]}

    def _tool_missing(self, target: Target, tool: str, how: str) -> Finding:
        return self._info(
            target,
            f"Recon dependency missing: {tool}",
            f"{tool} is not available, so part of recon was skipped. Install it: {how}",
        )

    def _info(self, target: Target, title: str, description: str, location=None) -> Finding:
        return Finding(
            title=title,
            severity=Severity.INFO,
            owasp_category=OwaspCategory.UNMAPPED,
            target=target.name,
            source_module=self.name,
            description=description,
            location=location,
            tags=["recon", "diagnostic"],
        )
