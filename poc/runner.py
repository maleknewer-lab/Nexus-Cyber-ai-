"""
PoC execution — local-only, fail-closed.

This is the one place in the project that *sends* a PoC. It refuses to do so
unless every one of these holds:

* the caller opted in explicitly (``allow_run=True`` — wired to a flag);
* the PoC is runnable (an HTTP request we built, never a generated script);
* the target is a *local copy you own*: a loopback host, or a target marked
  ``is_local: true`` in scope.yaml;
* the request URL is still within the authorized scope (``scope.authorize``);
* the URL's host **resolves** only to loopback addresses (or, for an
  ``is_local`` target, loopback/private addresses) — so a "localhost" alias
  that actually points at a public IP is rejected.

Any failure raises :class:`PocSafetyError` and nothing is sent. Scripts
(``language != "http"``) are never executed here; they are for the owner to run
by hand on their own copy.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from core.scope import Scope, Target
from poc.poc import Poc

# Hostnames that are loopback by name (before any DNS resolution).
_LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0"}

# Hard caps so an executed PoC cannot hang or pull a huge body.
_TIMEOUT = 10.0
_MAX_BODY = 64 * 1024


class PocSafetyError(Exception):
    """Raised, fail-closed, when a PoC may not be executed against a target."""


def _host_of(value: str) -> str:
    parsed = urlsplit(value if "://" in value else f"//{value}", scheme="http")
    return (parsed.hostname or "").strip().lower()


def _is_loopback_name(host: str) -> bool:
    host = host.strip().lower()
    return host in _LOOPBACK_NAMES or host.endswith(".localhost")


def _resolved_ips(host: str) -> List[ipaddress._BaseAddress]:
    """Every IP ``host`` resolves to (raises ``PocSafetyError`` if it cannot)."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise PocSafetyError(f"Cannot resolve host {host!r}; refusing to run PoC.") from exc
    ips = []
    for info in infos:
        addr = info[4][0].split("%")[0]  # strip IPv6 zone id
        try:
            ips.append(ipaddress.ip_address(addr))
        except ValueError:
            continue
    if not ips:
        raise PocSafetyError(f"Host {host!r} resolved to no usable address.")
    return ips


def is_local_target(target: Target) -> bool:
    """
    True when ``target`` is a local copy a PoC may run against.

    Fail-closed: a target with no hosts/urls and no ``is_local`` flag is *not*
    local. An ``is_local`` target is trusted to be local. Otherwise every
    declared host/url must be a loopback name.
    """
    if target.is_local:
        return True
    hosts = [h for h in target.hosts] + [_host_of(u) for u in target.urls]
    hosts = [h for h in hosts if h]
    return bool(hosts) and all(_is_loopback_name(h) for h in hosts)


def assert_runnable_locally(poc: Poc, target: Target, scope: Scope) -> str:
    """
    Verify ``poc`` may be executed against ``target`` and return the URL.

    Raises :class:`PocSafetyError` on any violation. Sends nothing.
    """
    if not poc.runnable or poc.request is None:
        raise PocSafetyError("PoC is not runnable (no HTTP request to replay).")
    if not is_local_target(target):
        raise PocSafetyError(
            f"Target {target.name!r} is not a local copy. A PoC runs only against "
            "a loopback host or a target marked is_local: true in scope.yaml.")

    url = poc.request.url
    # Still in authorized scope (defence in depth; same gate the scanners use).
    if not scope.is_authorized(target.name, url):
        raise PocSafetyError(f"{url!r} is outside the authorized scope of {target.name!r}.")

    host = _host_of(url)
    if not host:
        raise PocSafetyError(f"PoC request URL has no host: {url!r}.")

    # The decisive check: where does the host actually point?
    if not _is_loopback_name(host):
        ips = _resolved_ips(host)
        for ip in ips:
            if ip.is_loopback:
                continue
            if target.is_local and (ip.is_private or ip.is_link_local):
                continue
            raise PocSafetyError(
                f"Host {host!r} resolves to non-local address {ip}; refusing to run PoC.")
    return url


def run_poc(poc: Poc, target: Target, scope: Scope, allow_run: bool = False) -> Dict[str, Any]:
    """
    Execute ``poc`` against ``target`` — only if allowed — and return a result.

    With ``allow_run=False`` (the default) nothing is sent and the result
    records ``status="skipped"``. With ``allow_run=True`` the full safety gate
    above must pass, then the single HTTP request is sent (redirects NOT
    followed) and a compact result is returned and also stored on ``poc.run``.

    On any safety failure the result records ``status="refused"`` with the
    reason — it never raises into the pipeline.
    """
    if not allow_run:
        poc.run = {"status": "skipped",
                   "detail": "التنفيذ غير مفعّل (استخدم خيار تشغيل الإثبات)."}
        return poc.run

    try:
        url = assert_runnable_locally(poc, target, scope)
    except PocSafetyError as exc:
        poc.run = {"status": "refused", "detail": str(exc)}
        return poc.run

    import requests  # local import: generation/guarding never needs it

    req = poc.request
    try:
        resp = requests.request(
            req.method, url, headers=req.headers or None,
            data=req.body.encode("utf-8") if req.body else None,
            timeout=_TIMEOUT, allow_redirects=False, stream=True)
        body = resp.raw.read(_MAX_BODY, decode_content=True) or b""
        snippet = body.decode("utf-8", "replace")
        location = resp.headers.get("Location")
        poc.run = {
            "status": "ran",
            "ran_against": url,
            "status_code": resp.status_code,
            "response_headers": {k: v for k, v in resp.headers.items()
                                 if k.lower() in ("location", "content-type", "set-cookie")},
            "response_snippet": snippet[:_MAX_BODY],
            "location": location,
            "note": "النتيجة للمراجعة اليدوية؛ راجع حقل «متوقع» للحكم على وجود الثغرة.",
        }
    except requests.RequestException as exc:
        poc.run = {"status": "error", "ran_against": url, "detail": str(exc)}
    return poc.run
