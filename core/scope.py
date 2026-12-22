"""
Scope — the authorization boundary, enforced in code.

The single most important safety property of this framework: **no module may
touch a target that is not explicitly listed in scope.yaml.** This is not a
documentation convention — it is a hard gate. Every network-touching module
calls :meth:`Scope.authorize` (or :meth:`Scope.is_authorized`) before it opens
a connection, and the orchestrator refuses to run a module against an
out-of-scope target.

A target is identified by a human-readable ``name`` (e.g. ``"xpark-staging"``)
and a ``type`` (web / mobile / network). Matching of concrete hosts/URLs is done
against the authorized values declared for that target, so a typo or an
accidental production hostname simply fails closed.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlparse

import yaml


class TargetType(str, Enum):
    """The kinds of target the framework supports; functions are separated per type."""

    WEB = "web"
    MOBILE = "mobile"
    NETWORK = "network"


class ScopeError(Exception):
    """Raised when an action is attempted against an out-of-scope target."""


@dataclass
class Target:
    """
    One authorized target.

    Attributes
    ----------
    name:
        Unique, human-readable identifier used throughout findings/reports.
    type:
        One of :class:`TargetType`.
    hosts:
        Authorized hostnames / IPs / CIDR ranges. A concrete host is in scope
        only if it matches one of these.
    urls:
        Authorized base URLs (web targets). A request URL is in scope only if
        its host matches ``hosts`` or it starts with one of these base URLs.
    code_path:
        Local filesystem path to the target's source code (used by the SAST
        and SCA modules). Only a path you own and declared here is scanned.
    allow_active_scan:
        Opt-in for intrusive DAST (ZAP active scan, i.e. attack payloads).
        Defaults to ``False`` — fail-closed: without it only passive DAST runs.
    is_local:
        Declares this target is a *local copy you own* (e.g. a Docker clone on
        your machine). Only then may a generated PoC be executed against it, and
        only after the host is confirmed to resolve to a loopback/private
        address. Defaults to ``False`` — fail-closed. Loopback hosts
        (127.0.0.1 / localhost / ::1) are treated as local even without it.
    description / owner / notes:
        Free-form metadata for the report and the audit trail.
    """

    name: str
    type: TargetType
    hosts: List[str] = field(default_factory=list)
    urls: List[str] = field(default_factory=list)
    code_path: Optional[str] = None
    allow_active_scan: bool = False
    is_local: bool = False
    description: str = ""
    owner: str = ""
    notes: str = ""

    def _host_matches(self, host: str) -> bool:
        host = host.strip().lower()
        if not host:
            return False
        for allowed in self.hosts:
            allowed = allowed.strip().lower()
            if not allowed:
                continue
            if host == allowed:
                return True
            # CIDR / IP range support for network targets.
            try:
                net = ipaddress.ip_network(allowed, strict=False)
                if ipaddress.ip_address(host) in net:
                    return True
            except ValueError:
                pass
        return False

    def allows_host(self, host: str) -> bool:
        return self._host_matches(host)

    def allows_url(self, url: str) -> bool:
        parsed = urlparse(url if "://" in url else f"//{url}", scheme="http")
        host = parsed.hostname or ""
        if host and self._host_matches(host):
            return True
        normalized = url.rstrip("/")
        for base in self.urls:
            if normalized.startswith(base.rstrip("/")):
                return True
        return False


@dataclass
class Scope:
    """Collection of authorized targets loaded from scope.yaml."""

    engagement: str
    authorized: bool
    targets: Dict[str, Target] = field(default_factory=dict)

    # ---- loading -------------------------------------------------------

    @classmethod
    def from_file(cls, path: str | Path) -> "Scope":
        path = Path(path)
        if not path.is_file():
            raise ScopeError(f"Scope file not found: {path}")
        with path.open("r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, raw: Dict) -> "Scope":
        engagement = str(raw.get("engagement", "unnamed-engagement"))
        # Explicit, affirmative authorization flag. Fails closed if absent.
        authorized = bool(raw.get("authorized", False))

        targets: Dict[str, Target] = {}
        for entry in raw.get("targets", []) or []:
            if not isinstance(entry, dict) or "name" not in entry:
                raise ScopeError(f"Invalid target entry in scope: {entry!r}")
            try:
                ttype = TargetType(str(entry.get("type", "")).lower())
            except ValueError:
                raise ScopeError(
                    f"Target {entry['name']!r} has invalid type "
                    f"{entry.get('type')!r}; must be one of "
                    f"{[t.value for t in TargetType]}"
                )
            target = Target(
                name=str(entry["name"]),
                type=ttype,
                hosts=[str(h) for h in entry.get("hosts", []) or []],
                urls=[str(u) for u in entry.get("urls", []) or []],
                code_path=(str(entry["code_path"]) if entry.get("code_path") else None),
                # Only a literal YAML `true` opts in; strings like "yes" do not.
                allow_active_scan=entry.get("allow_active_scan") is True,
                is_local=entry.get("is_local") is True,
                description=str(entry.get("description", "")),
                owner=str(entry.get("owner", "")),
                notes=str(entry.get("notes", "")),
            )
            if target.name in targets:
                raise ScopeError(f"Duplicate target name in scope: {target.name!r}")
            targets[target.name] = target

        return cls(engagement=engagement, authorized=authorized, targets=targets)

    # ---- enforcement ---------------------------------------------------

    def _require_global_authorization(self) -> None:
        if not self.authorized:
            raise ScopeError(
                "Scope is not marked as authorized. Set `authorized: true` in "
                "scope.yaml only for engagements you own and are permitted to test."
            )

    def get_target(self, name: str) -> Target:
        self._require_global_authorization()
        target = self.targets.get(name)
        if target is None:
            raise ScopeError(
                f"Target {name!r} is not in scope. Known targets: "
                f"{sorted(self.targets)}"
            )
        return target

    def is_authorized(self, target_name: str, host_or_url: Optional[str] = None) -> bool:
        """Non-raising check. Returns True only if everything is explicitly in scope."""
        try:
            target = self.get_target(target_name)
        except ScopeError:
            return False
        if host_or_url is None:
            return True
        if "://" in host_or_url or "/" in host_or_url:
            return target.allows_url(host_or_url)
        return target.allows_host(host_or_url)

    def authorize(self, target_name: str, host_or_url: Optional[str] = None) -> Target:
        """
        Raising check — call this right before any connection.

        Returns the :class:`Target` on success; raises :class:`ScopeError`
        (fail-closed) otherwise.
        """
        target = self.get_target(target_name)
        if host_or_url is not None and not self.is_authorized(target_name, host_or_url):
            raise ScopeError(
                f"{host_or_url!r} is not within the authorized scope of target "
                f"{target_name!r}. Refusing to proceed."
            )
        return target
