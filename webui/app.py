"""
FastAPI app behind the local web UI.

The server can start scans, so other web pages open in the same browser must
not be able to drive it. Besides binding to 127.0.0.1 (see ``nexus_web.py``):

* the ``Host`` header must be a loopback name (blocks DNS rebinding);
* every ``/api`` call needs a per-process token that only our page contains
  (blocks cross-site requests);
* a strict CSP backs up the page, which renders scanner output as text only.
"""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import List, Literal

import yaml
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel
from starlette.middleware.trustedhost import TrustedHostMiddleware

from core.scope import Scope, ScopeError
from reporting import reporter
from webui.runs import RunBusyError, RunManager

ROOT = Path(__file__).resolve().parent.parent
_PAGE = Path(__file__).with_name("index.html")


class RunRequest(BaseModel):
    scope: str
    targets: List[str]
    modules: List[Literal["recon", "sast", "sca", "dast"]]
    active: bool = False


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

    @app.get("/api/run", dependencies=api)
    def status(since: int = 0) -> dict:
        run = runs.current
        return {"run": run.snapshot(max(since, 0)) if run else None}

    @app.get("/api/report", dependencies=api)
    def report() -> Response:
        run = runs.current
        if run is None or run.state == "running":
            raise HTTPException(409, "No finished scan to report on.")
        return Response(reporter.to_json(run.results), media_type="application/json")

    return app
