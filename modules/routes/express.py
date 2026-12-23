"""
Routes of Express applications.

Routers are followed across files, so a ``router.use(requireLogin)`` or an
``app.use('/admin', isAdmin, adminRouter)`` in another file counts for the routes
behind it.

Understood: ``app``/``Router()`` objects, ``.route()`` chains, ``app.use`` with and
without a path, ``require``/``import`` of routers, and ``module.exports = (app) =>
{...}`` files. ``Route.mounted`` is False when no place was found where a router
is mounted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from modules.routes.base import Call, Route, RouteMap, RouteReader
from modules.routes.js_source import Project, SourceFile, close, split


@dataclass
class _Event:
    pos: int
    kind: str  # "route" | "use" | "call"
    recv: str
    method: str = ""
    paths: List[str] = field(default_factory=list)
    args: List[Tuple[int, int]] = field(default_factory=list)


_REQUIRE_EXPRESS = r"require\(\s*['\"]express['\"]\s*\)"
_ROUTER_INIT = re.compile(
    r"([\w$]+)\s*(?::\s*[\w$.]+\s*)?=\s*(?:new\s+)?(?:(?:express|" + _REQUIRE_EXPRESS +
    r")\s*\(|(?:(?:[\w$]+|" + _REQUIRE_EXPRESS + r")\s*\.\s*)?Router\s*\()")
_ANY_INIT = r"(?:\b(?:const|let|var)\s+|\.\s*){0}\s*(?::[^=\n]+)?=(?!=)"
_ROUTER_NAME = re.compile(r"^(?:app|server|\w*[rR]outer)$")
_CALL = re.compile(
    r"(?<![\w$.)\]])(?:this\s*\.\s*)?(?P<recv>[\w$]+)\s*\.\s*(?P<m>get|post|put|patch|delete|all|use|route)\s*(?:<[^()]*>)?\s*\(")
_CHAINED = re.compile(r"\s*\.\s*(?P<m>get|post|put|patch|delete|all)\s*(?:<[^()]*>)?\s*\(")
_STRING = re.compile(r"""^(['"`])(.*)\1$""", re.DOTALL)


class _File(SourceFile):
    def __init__(self, project: Project, path: Path) -> None:
        super().__init__(project, path)
        self.routers = {m.group(1) for m in _ROUTER_INIT.finditer(self.text)}
        self.is_app = bool(re.search(rf"=\s*(?:express|{_REQUIRE_EXPRESS})\s*\(\s*\)", self.text))
        self.events = self._read_events()

    # ---- routes and mounts --------------------------------------------

    def _is_router(self, name: str) -> bool:
        if name in self.routers:
            return True
        # A parameter called app or router; not e.g. "const server = axios.create()".
        return bool(_ROUTER_NAME.match(name)) and name not in self.imports and not re.search(
            _ANY_INIT.format(re.escape(name)), self.code)

    def _read_events(self) -> List[_Event]:
        events: List[_Event] = []
        for m in _CALL.finditer(self.code):
            recv = m.group("recv")
            if not self._is_router(recv):
                continue
            open_at, method, route_paths = m.end() - 1, m.group("m"), None
            start = m.start("recv")
            while True:
                end = close(self.code, open_at)
                args = split(self.code, open_at + 1, end)
                event = self._event(start, recv, method, args, route_paths)
                if method == "route" and args:
                    route_paths = self._paths(args[0]) or [f"{{{self._slice(args[0])}}}"]
                elif event:
                    events.append(event)
                chained = _CHAINED.match(self.code, end + 1)
                if chained is None:
                    break
                start, open_at, method = chained.start("m"), chained.end() - 1, chained.group("m")
        # registerRoutes(app) and require('./routes')(app)
        for m in re.finditer(r"(?<![\w$.])(require\(\s*['\"][^'\"\n]*['\"]\s*\)|[\w$]+(?:\.[\w$]+)?)\s*\(\s*(?:this\.)?([\w$]+)\b",
                             self.text):
            callee, recv = m.groups()
            if self._is_router(recv) and (callee.startswith("require") or callee.split(".")[0] in self.imports):
                events.append(_Event(m.start(), "call", recv, args=[m.span(1)]))
        return sorted(events, key=lambda e: e.pos)

    def _event(self, pos: int, recv: str, method: str, args, route_paths) -> Optional[_Event]:
        if method == "route" or not args:
            return None
        if method == "use":
            paths = self._paths(args[0])
            return _Event(pos, "use", recv, paths=paths or ["/"], args=args[1:] if paths else args)
        if route_paths is None:
            if len(args) < 2:  # app.get('port') reads a setting
                return None
            route_paths, args = self._paths(args[0]) or [f"{{{self._slice(args[0])}}}"], args[1:]
        return _Event(pos, "route", recv, method.upper(), route_paths, args)

    def _paths(self, span: Tuple[int, int]) -> List[str]:
        """The path(s) an argument stands for, [] if it is not a path."""
        text = self.text[span[0]:span[1]].strip()
        if text.startswith("["):
            out = []
            for item in split(self.code, span[0] + 1, span[1] - 1):
                out += self._paths(item)
            return out
        if self.code[span[0]] == "/":  # a regular expression
            return [text]
        pieces = [self._string(p.strip()) for p in text.split("+")]
        if any(p is None for p in pieces):
            return []
        return ["".join(p for p in pieces if p is not None)]

    def _string(self, text: str) -> Optional[str]:
        m = _STRING.match(text)
        if m and m.group(1) not in m.group(2):
            if m.group(1) != "`":
                return m.group(2)
            return re.sub(r"\$\{([^}]*)\}", lambda v: self._string(v.group(1).strip()) or f"{{{v.group(1)}}}", m.group(2))
        if re.fullmatch(r"[\w$]+", text):
            const = re.search(rf"\bconst\s+{re.escape(text)}\s*(?::\s*string\s*)?=\s*(['\"])([^'\"\n]*)\1", self.text)
            return const.group(2) if const else None
        return None


class _ExpressProject(Project):
    file_type = _File

    def routes(self) -> List[Route]:
        files = [f for f in self._files.values() if f and f.events]
        mounts: Dict[Tuple[str, int], List[Tuple[_File, str]]] = {}
        children: Set[Tuple[str, str]] = set()
        for f in files:
            for event in f.events:
                if event.kind == "route":
                    continue
                for span in event.args:
                    found = self._mounted(f, event, span)
                    if found:
                        mounts[(f.rel, span[0])] = found
                        children |= {(c.rel, r) for c, r in found if (c.rel, r) != (f.rel, event.recv)}

        out: List[Route] = []
        for f in files:
            for recv in dict.fromkeys(e.recv for e in f.events):
                if (f.rel, recv) not in children:
                    is_app = f.is_app and recv in f.routers
                    self._visit(f, recv, "", [], is_app, mounts, out, ())
        return _merge(out)

    def _mounted(self, f: _File, event: _Event, span: Tuple[int, int]) -> List[Tuple[_File, str]]:
        """The routers that an argument of ``use`` (or a called function) brings in."""
        text = f.text[span[0]:span[1]]
        if event.kind == "use" and text in f.routers:
            return [(f, text)]
        required = f._inline_require(text)
        if required:
            child, export = self.file(required), None
        else:
            m = re.match(r"([\w$]+)(?:\.([\w$]+))?(?:\(|$)", text)
            if not m or m.group(1) not in f.imports:
                return []
            path, export = f.imports[m.group(1)]
            child, export = self.file(path), m.group(2) or export
        if child is None or child is f:
            return []
        names = list(dict.fromkeys(e.recv for e in child.events))
        if event.kind == "call":  # module.exports = (app) => {...}
            names = [n for n in names if n not in child.routers]
        elif export in names:
            names = [export]
        else:
            names = [n for n in names if n in child.routers]
            default = re.search(r"\b(?:module\.exports\s*=|export\s+default)\s*([\w$]+)", child.code)
            if default and default.group(1) in names:
                names = [default.group(1)]
            elif export and len(names) > 1:
                return []
        return [(child, n) for n in names]

    def _visit(self, f: _File, recv: str, prefix: str, inherited: List[Call], mounted: bool,
               mounts, out: List[Route], stack: Tuple) -> None:
        if (f.rel, recv) in stack:
            return
        stack += ((f.rel, recv),)
        active: List[Tuple[str, Call]] = []
        for event in f.events:
            if event.recv != recv:
                continue
            for path in event.paths or ["/"]:
                before = inherited + [c for base, c in active if _covers(base, path)]
                if event.kind == "route":
                    calls = [c for span in event.args for c in f.calls(span)]
                    if calls:
                        out.append(Route(event.method, _join(prefix, path), f.rel, f.line(event.pos),
                                         before + calls[:-1], calls[-1], mounted,
                                         trace=partial(f.trace_argument, event.args[-1])))
                    continue
                own: List[Call] = []
                for span in event.args:
                    found = mounts.get((f.rel, span[0]))
                    if found:
                        for child, name in found:
                            self._visit(child, name, _join(prefix, path), before + own, mounted, mounts, out, stack)
                    elif event.kind == "use":
                        own += f.calls(span)
                active += [(path, c) for c in own]


def _join(prefix: str, path: str) -> str:
    joined = "/".join(p.strip("/") for p in (prefix, path) if p.strip("/"))
    return "/" + joined


def _covers(base: str, path: str) -> bool:
    """Whether middleware mounted at ``base`` runs for ``path``."""
    want = [p for p in base.strip("/").split("/") if p]
    have = [p for p in path.strip("/").split("/") if p]
    if want == ["*"]:
        return True
    return len(want) <= len(have) and all(
        w == h or w.startswith(":") or w == "*" for w, h in zip(want, have))


def _merge(routes: List[Route]) -> List[Route]:
    """
    One entry per method and path. ``app.get('/x', isLoggedIn)`` followed by
    ``app.get('/x', show)`` is one route with two steps, as Express runs them.
    """
    merged: Dict[Tuple[str, str, bool, str], Route] = {}
    for r in routes:
        # Without a known mount point, equal paths in two files are different routes.
        key = (r.method, r.path, r.mounted, "" if r.mounted else r.file)
        first = merged.get(key)
        if first is None:
            merged[key] = r
        elif (first.file, first.line) != (r.file, r.line) and (
                not first.handler.body or re.search(r"\bnext\s*\(|jwt", first.handler.body, re.IGNORECASE)):
            r.middleware = [*first.middleware, first.handler, *r.middleware]
            merged[key] = r
        # Otherwise the first handler answers and the second never runs.
    return list(merged.values())


class ExpressReader(RouteReader):
    framework = "Express"

    def read(self, root: Path) -> RouteMap:
        return RouteMap(_ExpressProject(root).routes())
