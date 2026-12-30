"""
FastAPI app behind the local web UI.

The server can start scans, so other web pages open in the same browser must
not be able to drive it. Besides binding to 127.0.0.1 (see ``nexus_web.py``):

* the ``Host`` header must be a loopback name (blocks DNS rebinding);
* every ``/api`` call needs a per-process token that only our page contains
  (blocks cross-site requests);
* a strict CSP backs up the page, which renders scanner output as text only.

The HTML report opens as a normal link, which cannot carry the token header, so
its URL carries a signature that is valid for that one report only.
"""

from __future__ import annotations

import hmac
import logging
import secrets
from pathlib import Path
from typing import List, Literal
from urllib.parse import urlencode

import yaml
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

import knowledge_base
import poc
from core.fingerprint import fingerprint
from core.scope import Scope, ScopeError, TargetType
from core.suppressions import SuppressionStore, is_user_mark
from modules.dast import DastModule
from reporting import html_report, reporter
from reporting.scan_view import AUTO, NONE, ScanView, load_view
from webui.runs import RunBusyError, RunManager

ROOT = Path(__file__).resolve().parent.parent
_PAGE = Path(__file__).with_name("index.html")

log = logging.getLogger("nexus.web")


class RunRequest(BaseModel):
    scope: str
    targets: List[str]
    modules: List[Literal["recon", "sast", "authz", "finance", "sca", "dast"]]
    active: bool = False


class PreflightRequest(BaseModel):
    scope: str
    targets: List[str]


class MarkRequest(BaseModel):
    fingerprint: str
    reason: str = Field(default="", max_length=500)


class VerifyRequest(BaseModel):
    finding_id: str


def _view_json(view: ScanView, report_url: str) -> dict:
    findings, entries = [], {}
    for f in view.record.findings:
        entry = knowledge_base.lookup(f)
        if entry:
            entries[entry.id] = {"title": entry.title, "explanation": entry.explanation,
                                 "fix": entry.fix, "example": entry.example}
        findings.append({
            **f.to_dict(), "fingerprint": fingerprint(f), "change": view.change.get(f.id),
            "user_mark": is_user_mark(f), "kb": entry.id if entry else None,
        })
    diff = view.diff
    return {
        "scan": view.record.meta(), "findings": findings, "kb": entries, "report_url": report_url,
        "base": view.base.id if view.base else None,
        "diff": diff and {
            "counts": diff.counts(), "first_checked": diff.first_checked,
            **{name: [f.to_dict() for f in getattr(diff, name)] for name in ("fixed", "not_rechecked")},
        },
    }


def _finding_json(f) -> dict:
    """One finding in the same shape the page already consumes (minus ``change``,
    which only a comparison produces and which verification never alters)."""
    entry = knowledge_base.lookup(f)
    return {
        **f.to_dict(), "fingerprint": fingerprint(f),
        "user_mark": is_user_mark(f), "kb": entry.id if entry else None,
    }


def _load_scope(path: str) -> Scope:
    path = path.strip().strip('"')  # Windows' "Copy as path" adds quotes
    if not path:
        raise HTTPException(400, "Enter the path of a scope file.")
    try:
        return Scope.from_file(path)
    except ScopeError as exc:
        raise HTTPException(400, str(exc)) from exc
    except (OSError, UnicodeDecodeError, yaml.YAMLError, AttributeError, TypeError) as exc:
        raise HTTPException(400, f"Not a valid scope file: {path}") from exc


def _find_scope_files() -> List[str]:
    found = [*ROOT.glob("scope/*.y*ml"), *ROOT.glob("benchmark/scope*.y*ml")]
    # The user's own scope files first, the example last.
    found.sort(key=lambda p: ("example" in p.name, p.parent.name != "scope", p.name))
    return [p.relative_to(ROOT).as_posix() for p in found]


def create_app(runs: RunManager | None = None) -> FastAPI:
    runs = runs or RunManager()
    token = secrets.token_urlsafe(32)
    marks = SuppressionStore()

    def load_scan(scan_id: str, base: str = NONE) -> ScanView:
        try:
            return load_view(runs.history, marks, runs.load(scan_id), base)
        except KeyError as exc:
            raise HTTPException(404, "No such scan.") from exc
        except ValueError as exc:
            raise HTTPException(500, str(exc)) from exc

    def sign(scan_id: str, base: str) -> str:
        return hmac.new(token.encode(), f"{scan_id}/{base}".encode(), "sha256").hexdigest()

    def require_token(x_nexus_token: str = Header(default="")) -> None:
        if not secrets.compare_digest(x_nexus_token.encode(), token.encode()):
            raise HTTPException(403, "Missing or stale session token. Reload the page.")

    app = FastAPI(title="Nexus Cyber-AI", docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
    api = [Depends(require_token)]

    @app.get("/", response_class=HTMLResponse)
    def page() -> HTMLResponse:
        nonce = secrets.token_urlsafe(16)
        html = _PAGE.read_text(encoding="utf-8")
        html = html.replace("__TOKEN__", token).replace("__NONCE__", nonce)
        return HTMLResponse(html, headers={
            "Content-Security-Policy": (
                f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; "
                "frame-ancestors 'none'"),
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
        })

    @app.get("/api/scopes", dependencies=api)
    def scopes() -> dict:
        return {"files": _find_scope_files()}

    @app.get("/api/scope", dependencies=api)
    def scope(path: str) -> dict:
        loaded = _load_scope(path)
        return {
            "engagement": loaded.engagement,
            "authorized": loaded.authorized,
            "targets": [{
                "name": t.name, "type": t.type.value, "hosts": t.hosts, "urls": t.urls,
                "code_path": t.code_path, "allow_active_scan": t.allow_active_scan,
                "description": t.description,
            } for t in loaded.targets.values()],
        }

    @app.post("/api/run", dependencies=api, status_code=202)
    def start(req: RunRequest) -> dict:
        # Re-read the file: what counts is the scope at the moment of starting.
        loaded = _load_scope(req.scope)
        try:
            run = runs.start(loaded, req.scope, req.targets, req.modules, req.active)
        except ScopeError as exc:
            raise HTTPException(403, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        except RunBusyError as exc:
            raise HTTPException(409, str(exc)) from exc
        return run.snapshot()

    @app.post("/api/preflight", dependencies=api)
    def preflight(req: PreflightRequest) -> dict:
        # Scans nothing: asks for the tools and sends one request to each target URL.
        loaded = _load_scope(req.scope)
        try:
            targets = [loaded.authorize(name) for name in req.targets]
            checks = DastModule().preflight(
                [t for t in targets if t.type is TargetType.WEB], loaded)
        except ScopeError as exc:
            raise HTTPException(403, str(exc)) from exc
        return {"checks": [c.to_dict() for c in checks]}

    @app.get("/api/run", dependencies=api)
    def status(since: int = 0) -> dict:
        run = runs.current
        return {"run": run.snapshot(max(since, 0)) if run else None}

    @app.get("/api/scans", dependencies=api)
    def scans() -> dict:
        return {"scans": runs.history.list()}

    @app.get("/api/scans/{scan_id}", dependencies=api)
    def scan(scan_id: str, base: str = AUTO) -> dict:
        view = load_scan(scan_id, base)
        used = view.base.id if view.base else NONE
        query = urlencode({"base": used, "sig": sign(scan_id, used)})
        return _view_json(view, f"/report/{scan_id}?{query}")

    @app.get("/api/scans/{scan_id}/json", dependencies=api)
    def scan_json(scan_id: str) -> Response:
        return Response(reporter.to_json(load_scan(scan_id).record.results),
                        media_type="application/json")

    @app.post("/api/scans/{scan_id}/false-positives", dependencies=api, status_code=201)
    def mark(scan_id: str, req: MarkRequest) -> dict:
        record = load_scan(scan_id).record
        try:
            return marks.add(req.fingerprint, record.findings, req.reason)
        except KeyError as exc:
            raise HTTPException(404, "No such finding in this scan.") from exc
        except (OSError, ValueError) as exc:
            raise HTTPException(500, str(exc)) from exc

    @app.post("/api/scans/{scan_id}/verify", dependencies=api)
    def verify(scan_id: str, req: VerifyRequest) -> dict:
        # Run ONE finding's PoC against the local copy and judge it. Execution is
        # fail-closed in poc.runner (loopback / is_local only); a non-local target
        # is refused there and nothing is sent. Started only by this call — i.e. a
        # click — never automatically.
        try:
            record = runs.load(scan_id)
        except KeyError as exc:
            raise HTTPException(404, "No such scan.") from exc
        except ValueError as exc:
            raise HTTPException(500, str(exc)) from exc
        if not record.scope_path:
            raise HTTPException(409, "This scan has no recorded scope file, so a PoC "
                                "cannot be run for it. Re-run the scan, then verify.")
        scope = _load_scope(record.scope_path)  # re-read: the scope at run time
        finding = next((f for f in record.findings if f.id == req.finding_id), None)
        if finding is None:
            raise HTTPException(404, "No such finding in this scan.")
        data = finding.evidence.get("poc")
        if not (isinstance(data, dict) and data.get("runnable")):
            raise HTTPException(400, "This finding has no runnable PoC; only a manual "
                                "test plan is available.")
        poc.verify_finding(finding, scope, allow_run=True)
        try:
            runs.history.save(record)  # persist the verdict; the report reflects it
        except (OSError, ValueError) as exc:  # the verdict is still returned
            log.error("Could not persist verification for scan %s: %s", scan_id, exc)
        return {"finding": _finding_json(finding)}

    @app.delete("/api/false-positives/{fp}", dependencies=api, status_code=204)
    def unmark(fp: str) -> None:
        try:
            marks.remove(fp)
        except KeyError as exc:
            raise HTTPException(404, "Not marked.") from exc
        except (OSError, ValueError) as exc:
            raise HTTPException(500, str(exc)) from exc

    @app.get("/report/{scan_id}", response_class=HTMLResponse)
    def report(scan_id: str, base: str = NONE, sig: str = "", download: bool = False) -> HTMLResponse:
        if not hmac.compare_digest(sig.encode(), sign(scan_id, base).encode()):
            raise HTTPException(403, "Stale report link. Open the report from the main page.")
        headers = {
            # Style and script are restricted by the CSP inside the report itself.
            "Content-Security-Policy": "frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
        }
        view = load_scan(scan_id, base)
        if download:
            headers["Content-Disposition"] = f'attachment; filename="nexus-report-{view.record.id}.html"'
        return HTMLResponse(html_report.render(view), headers=headers)

    return app
