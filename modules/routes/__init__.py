"""
Routes of an application, whatever framework it is written in.

:func:`read_routes` asks every reader in ``READERS``. A framework that is present
but has no reader yet is reported as a gap, so that its absence from the results
never looks like a clean bill of health.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Dict, List

from modules.routes.base import Call, Route, RouteMap, RouteReader
from modules.routes.express import ExpressReader
from modules.routes.nextjs import NextReader

__all__ = ["Call", "Route", "RouteMap", "RouteReader", "READERS", "read_routes", "unread_frameworks"]

READERS: List[RouteReader] = [ExpressReader(), NextReader()]

_SKIP = {"node_modules", "vendor", "dist", "build", "venv", "site-packages", "__pycache__"}
_IN_DEPENDENCIES: Dict[str, Dict[str, str]] = {
    "package.json": {r'"@nestjs/core"\s*:': "NestJS", r'"fastify"\s*:': "Fastify", r'"koa"\s*:': "Koa",
                     r'"hono"\s*:': "Hono", r'"nuxt"\s*:': "Nuxt"},
    "composer.json": {r'"laravel/framework"\s*:': "Laravel", r'"symfony/framework-bundle"\s*:': "Symfony"},
    **{name: {r"(?im)^\W*django\b(?!-)": "Django", r"(?im)^\W*flask\b(?!-)": "Flask",
              r"(?im)^\W*fastapi\b(?!-)": "FastAPI"}
       for name in ("requirements.txt", "pyproject.toml", "Pipfile")},
}
_WORDPRESS = re.compile(r"^[ \t/*#]*(?:Plugin|Theme) Name:", re.MULTILINE)


def read_routes(root: str | Path) -> RouteMap:
    out = RouteMap()
    for reader in READERS:
        found = reader.read(Path(root))
        out.routes += found.routes
        out.gaps += found.gaps
    unread = unread_frameworks(Path(root))
    if unread:
        out.gaps.append(f"{', '.join(unread)}: not supported yet, needs a manual review.")
    return out


def unread_frameworks(root: Path) -> List[str]:
    """Frameworks seen in the project that no reader understands."""
    found = set()
    for folder, dirs, files in os.walk(root):
        depth = len(Path(folder).relative_to(root).parts)
        dirs[:] = [] if depth >= 4 else sorted(d for d in dirs if d not in _SKIP and not d.startswith("."))
        for name in files:
            if name in ("wp-config.php", "wp-config-sample.php", "wp-load.php"):
                found.add("WordPress")
            elif name in _IN_DEPENDENCIES or name.endswith(".php") or name == "style.css":
                try:
                    with open(Path(folder) / name, encoding="utf-8", errors="replace") as fh:
                        text = fh.read(200_000 if name in _IN_DEPENDENCIES else 8192)
                except OSError:
                    continue
                if name not in _IN_DEPENDENCIES:
                    if _WORDPRESS.search(text):
                        found.add("WordPress")
                    elif name.endswith(".php"):
                        found.add("PHP")
                    continue
                found |= {label for pattern, label in _IN_DEPENDENCIES[name].items() if re.search(pattern, text)}
    if found & {"WordPress", "Laravel", "Symfony"}:
        found.discard("PHP")
    return sorted(found)
