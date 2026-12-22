"""
Route map of an Express application, read from its source code.

Answers, without running anything: which routes exist, under which full path,
and which middleware runs before each. Routers are followed across files, so a
``router.use(requireLogin)`` or an ``app.use('/admin', isAdmin, adminRouter)``
in another file counts for the routes behind it.

This is a reader for the usual ways of writing Express code, not a JavaScript
parser. What it understands: ``app``/``Router()`` objects, ``.route()`` chains,
``app.use`` with and without a path, ``require``/``import`` of routers, and
``module.exports = (app) => {...}`` files. What it cannot follow it says
(``Route.mounted`` is False when no place was found where a router is mounted).
"""

from __future__ import annotations

import logging
import re
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Set, Tuple

log = logging.getLogger("nexus.authz")

_EXTENSIONS = (".js", ".ts", ".mjs", ".cjs", ".mts", ".cts")
_SKIP_DIRS = {"node_modules", "bower_components", "dist", "build", "out", "coverage", "vendor",
              "public", "static", "test", "tests", "__tests__", "__mocks__", "e2e", "cypress"}
_SKIP_FILE = re.compile(r"\.(?:min|test|spec|d|bundle|config)\.[cm]?[jt]s$", re.IGNORECASE)
_MAX_FILE_BYTES = 1_000_000

METHODS = ("get", "post", "put", "patch", "delete", "all")


# ---------------------------------------------------------------------------
# Text level: comments, strings and brackets
# ---------------------------------------------------------------------------

_TOKEN = re.compile(r"""//[^\n]*|/\*.*?(?:\*/|\Z)|'(?:\\.|[^'\\\n])*'?|"(?:\\.|[^"\\\n])*"?|`|/""", re.DOTALL)
_REGEX = re.compile(r"/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+/[a-z]*")
_REGEX_BEFORE = re.compile(r"(?:^|[(,=:\[!&|?{};+\-*%~^<>]|\b(?:return|typeof|case|in|of|do|else))\s*$")


def _blank(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)


def _template_end(src: str, start: int) -> int:
    """Index after the closing backtick of the template literal at ``start``."""
    i, depth = start + 1, 0
    while i < len(src):
        c = src[i]
        if c == "\\":
            i += 1
        elif depth == 0 and c == "`":
            return i + 1
        elif c == "$" and depth == 0 and src.startswith("${", i):
            depth, i = 1, i + 1
        elif depth and c == "{":
            depth += 1
        elif depth and c == "}":
            depth -= 1
        elif depth and c == "`":
            i = _template_end(src, i) - 1
        i += 1
    return len(src)


def mask(src: str) -> Tuple[str, str]:
    """
    ``(code, text)``, both as long as ``src``: ``text`` has comments blanked,
    ``code`` also the contents of strings, templates and regular expressions, so
    that brackets in it always belong to the program.
    """
    code, text, pos = [], [], 0
    while True:
        m = _TOKEN.search(src, pos)
        if m is None:
            break
        start, end = m.span()
        plain = src[pos:start]
        code.append(plain)
        text.append(plain)
        tok = m.group()
        if tok[:2] in ("//", "/*"):
            code.append(_blank(tok))
            text.append(code[-1])
        else:
            if tok == "/":
                rx = _REGEX.match(src, start) if _REGEX_BEFORE.search(src[max(0, start - 40):start]) else None
                if rx is None:
                    code.append(tok)
                    text.append(tok)
                    pos = end
                    continue
                end = rx.end()
            elif tok == "`":
                end = _template_end(src, start)
            tok = src[start:end]
            code.append(tok[0] + _blank(tok[1:-1]) + tok[-1] if len(tok) > 1 else tok)
            text.append(tok)
        pos = end
    code.append(src[pos:])
    text.append(src[pos:])
    return "".join(code), "".join(text)


_PAIRS = {"(": ")", "[": "]", "{": "}"}


def _close(code: str, start: int) -> int:
    """Index of the bracket closing the one at ``start`` (or the end of the code)."""
    depth = 0
    for m in re.compile(r"[(\[{}\])]").finditer(code, start):
        depth += 1 if m.group() in _PAIRS else -1
        if depth == 0:
            return m.start()
    return len(code)


def _split(code: str, start: int, end: int) -> List[Tuple[int, int]]:
    """Spans of the comma-separated items in ``code[start:end]``, without blanks."""
    spans, depth, begin = [], 0, start
    for m in re.compile(r"[(\[{}\]),]").finditer(code, start, end):
        c = m.group()
        if c in _PAIRS:
            depth += 1
        elif c != ",":
            depth -= 1
        elif depth == 0:
            spans.append((begin, m.start()))
            begin = m.end()
    spans.append((begin, end))
    out = []
    for a, b in spans:
        piece = code[a:b]
        if piece.strip():
            out.append((a + len(piece) - len(piece.lstrip()), b - len(piece) + len(piece.rstrip())))
    return out


# ---------------------------------------------------------------------------
# File level
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Call:
    """A handler or middleware as written, plus the code behind the name if found."""

    text: str
    body: str = ""

    @property
    def name(self) -> str:
        """``security.isAuthorized`` for ``security.isAuthorized()``; "" if inline."""
        m = re.match(r"(?:await\s+|new\s+)?([\w$]+(?:\.[\w$]+)*)\s*(?:\(|$)", self.text)
        return m.group(1) if m and m.group(1) not in ("async", "function") else ""

    @property
    def arguments(self) -> str:
        return self.text[len(self.name):].strip() if self.name and "(" in self.text else ""

    @property
    def label(self) -> str:
        """For reports: without arguments, which may hold secrets, unless they are plain role names."""
        if not self.name:
            return "(inline)"
        roles = re.fullmatch(r"\((?:\s*\[?\s*['\"][a-zA-Z_:.-]{1,24}['\"]\s*\]?\s*,?)+\)", self.arguments)
        if roles and re.search(r"role|perm|author|restrict|allow|can", self.name, re.IGNORECASE):
            return self.name + self.arguments
        return self.name + ("()" if self.arguments else "")


@dataclass
class Route:
    method: str
    path: str
    file: str  # relative to the project, with forward slashes
    line: int
    middleware: List[Call]
    handler: Call
    mounted: bool = True


@dataclass
class _Event:
    pos: int
    kind: str  # "route" | "use" | "call"
    recv: str
    method: str = ""
    paths: List[str] = field(default_factory=list)
    args: List[Tuple[int, int]] = field(default_factory=list)


_IMPORTS = (
    re.compile(r"\b(?:const|let|var)\s+(?P<name>[\w$]+)(?:\s*:[^=\n]+)?\s*=\s*require\(\s*['\"](?P<path>[^'\"\n]+)['\"]\s*\)(?:\.(?P<member>[\w$]+))?"),
    re.compile(r"\b(?:const|let|var)\s*\{(?P<names>[^}]*)\}\s*=\s*require\(\s*['\"](?P<path>[^'\"\n]+)['\"]\s*\)"),
    re.compile(r"\bimport\s+(?:type\s+)?(?P<name>[\w$]+)?\s*,?\s*(?:\{(?P<names>[^}]*)\})?\s*from\s*['\"](?P<path>[^'\"\n]+)['\"]"),
    re.compile(r"\bimport\s*\*\s*as\s+(?P<name>[\w$]+)\s+from\s*['\"](?P<path>[^'\"\n]+)['\"]"),
    re.compile(r"\bimport\s+(?P<name>[\w$]+)\s*=\s*require\(\s*['\"](?P<path>[^'\"\n]+)['\"]\s*\)"),
)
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
_IDENT = re.compile(r"[\w$]+(?:\.[\w$]+)*")


class _File:
    def __init__(self, project: "Project", path: Path) -> None:
        self.project, self.path = project, path
        self.rel = path.relative_to(project.root).as_posix()
        self.code, self.text = mask(path.read_text(encoding="utf-8", errors="replace"))
        self._lines = [m.start() for m in re.finditer("\n", self.code)]
        self.imports: Dict[str, Tuple[Path, Optional[str]]] = {}  # name -> (file, export)
        self._read_imports()
        self.routers = {m.group(1) for m in _ROUTER_INIT.finditer(self.text)}
        self.is_app = bool(re.search(rf"=\s*(?:express|{_REQUIRE_EXPRESS})\s*\(\s*\)", self.text))
        self.events = self._read_events()

    def line(self, pos: int) -> int:
        return bisect_right(self._lines, pos - 1) + 1

    # ---- imports ------------------------------------------------------

    def _read_imports(self) -> None:
        for pattern in _IMPORTS:
            for m in pattern.finditer(self.text):
                found = m.groupdict()
                target = self.project.resolve(self.path, found["path"])
                if target is None:
                    continue
                if found.get("name"):
                    self.imports[found["name"]] = (target, found.get("member"))
                for item in (found.get("names") or "").split(","):
                    parts = re.split(r"\s*:\s*|\s+as\s+", item.strip())
                    if parts[0]:
                        self.imports[parts[-1]] = (target, parts[0])

    def _inline_require(self, text: str) -> Optional[Path]:
        m = re.match(r"require\(\s*['\"]([^'\"]+)['\"]\s*\)", text)
        return self.project.resolve(self.path, m.group(1)) if m else None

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
                end = _close(self.code, open_at)
                args = _split(self.code, open_at + 1, end)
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

    def _slice(self, span: Tuple[int, int]) -> str:
        return " ".join(self.text[span[0]:span[1]].split())[:60]

    def _paths(self, span: Tuple[int, int]) -> List[str]:
        """The path(s) an argument stands for, [] if it is not a path."""
        text = self.text[span[0]:span[1]].strip()
        if text.startswith("["):
            out = []
            for item in _split(self.code, span[0] + 1, span[1] - 1):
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

    # ---- code behind a name -------------------------------------------

    def call(self, span: Tuple[int, int]) -> Call:
        text = self.text[span[0]:span[1]]
        code = self.code[span[0]:span[1]]
        if "=>" in code or re.search(r"\bfunction\b", code):
            return Call(text, text)
        # wrap(controller.method): look behind every name in it.
        bodies = [self.definition(name) for name in dict.fromkeys(_IDENT.findall(code))]
        return Call(text, "\n".join(b for b in bodies if b))

    def calls(self, span: Tuple[int, int]) -> List[Call]:
        """Like :meth:`call`, with ``[a, b]`` and names of such arrays taken apart."""
        text = self.text[span[0]:span[1]]
        if text.startswith("["):
            return [c for item in _split(self.code, span[0] + 1, span[1] - 1) for c in self.calls(item)]
        if re.fullmatch(r"(?:\.\.\.)?[\w$]+", text):
            name = text.lstrip(".")
            array = re.search(rf"\b(?:const|let|var)\s+{re.escape(name)}\s*(?::[^=\n]+)?=\s*\[", self.code)
            if array:
                inner = (array.end(), _close(self.code, array.end() - 1))
                return [self.call(item) for item in _split(self.code, *inner)]
        return [self.call(span)]

    def definition(self, dotted: str, hops: int = 2) -> str:
        """Source of the function ``dotted`` refers to, "" if it cannot be found."""
        head, _, member = dotted.partition(".")
        member = member.split(".")[0]
        if head == "this":
            head, member = member, ""
        instance = re.search(rf"\b{re.escape(head)}\s*(?::[^=\n]+)?=\s*new\s+([\w$]+)", self.code)
        if instance and member:
            head = instance.group(1)
        if head in self.imports and hops:
            path, export = self.imports[head]
            other = self.project.file(path)
            if other is None:
                return ""
            wanted = member if member not in ("", "bind", "call", "default") else (export or "")
            return other._define(wanted) if wanted else other._default(hops - 1)
        return self._define(member or head)

    def _define(self, name: str) -> str:
        n = re.escape(name)
        m = (re.search(rf"\bfunction\s*\*?\s*{n}\s*(?:<[^()]*>)?\(", self.code)
             or re.search(rf"(?:\b(?:const|let|var)\s+|\bexports\.|\bthis\.|\b[\w$]+\.prototype\.){n}\s*(?::[^=\n]+)?=(?![=>])", self.code)
             or re.search(rf"^[ \t]*(?:(?:public|private|protected|static|async|readonly)\s+)*{n}\s*(?:<[^()]*>)?\((?=[^;]*?\)\s*(?::[^{{;=]*)?\{{)", self.code, re.MULTILINE)
             or re.search(rf"^[ \t]*(?:(?:public|private|protected|static|readonly)\s+)*{n}\s*(?::\s*(?=async\b|function\b|\(|[\w$.]+\()|=(?![=>]))", self.code, re.MULTILINE))
        return self._extent(m.start(), m.end()) if m else ""

    def _default(self, hops: int) -> str:
        m = re.search(r"\b(?:module\.exports\s*=(?!=)|export\s+default\b)\s*", self.code)
        if m is None:
            return ""
        name = re.match(r"([\w$]+)\s*(?:;|\n|$)", self.code[m.end():])
        if name and hops:
            return self.definition(name.group(1), hops)
        return self._extent(m.start(), m.end())

    def _extent(self, start: int, after: int) -> str:
        if self.code[after - 1] == "(":  # function or method: the body follows the parameters
            brace = self.code.find("{", _close(self.code, after - 1))
            return self.text[start:_close(self.code, brace) + 1] if brace >= 0 else ""
        depth = 0
        for m in re.compile(r"[(\[{}\]);,\n]").finditer(self.code, after):
            c = m.group()
            if c in _PAIRS:
                depth += 1
            elif c in ")]}":
                depth -= 1
                if depth < 0:
                    return self.text[start:m.start()]
            elif depth == 0 and (c != "\n" or not re.search(r"(?:=>|[=(,:?&|.+])\s*$", self.code[after - 1:m.start()])):
                if self.code[after:m.start()].strip():
                    return self.text[start:m.start()]
        return self.text[start:]


# ---------------------------------------------------------------------------
# Project level
# ---------------------------------------------------------------------------

class Project:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).resolve()
        self._files: Dict[Path, Optional[_File]] = {}
        self._paths = set(self._walk(self.root))
        for path in sorted(self._paths):
            self.file(path)

    def _walk(self, folder: Path) -> Iterator[Path]:
        try:
            entries = sorted(folder.iterdir())
        except OSError as exc:
            log.warning("Cannot read %s: %s", folder, exc)
            return
        for entry in entries:
            if entry.is_symlink():
                continue
            if entry.is_dir():
                if entry.name.lower() not in _SKIP_DIRS and not entry.name.startswith("."):
                    yield from self._walk(entry)
            elif entry.suffix in _EXTENSIONS and not _SKIP_FILE.search(entry.name):
                if entry.stat().st_size <= _MAX_FILE_BYTES:
                    yield entry

    def file(self, path: Path) -> Optional[_File]:
        if path not in self._files:
            self._files[path] = None  # also ends import cycles
            try:
                self._files[path] = _File(self, path)
            except OSError as exc:
                log.warning("Cannot read %s: %s", path, exc)
        return self._files[path]

    def resolve(self, importer: Path, spec: str) -> Optional[Path]:
        """The project file an import refers to; None for packages."""
        if spec.startswith("."):
            bases = [importer.parent / spec]
        elif spec.startswith(("@/", "~/")):
            bases = [self.root / "src" / spec[2:], self.root / spec[2:]]
        else:
            return None
        for base in bases:
            base = Path(*base.parts)
            stem = base.with_suffix("") if base.suffix in _EXTENSIONS else base
            candidates = [base, *(stem.with_name(stem.name + e) for e in _EXTENSIONS),
                          *(base / f"index{e}" for e in _EXTENSIONS)]
            for candidate in candidates:
                candidate = candidate.resolve()
                if candidate in self._paths:
                    return candidate
        return None

    # ---- walking the routers ------------------------------------------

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
                                         before + calls[:-1], calls[-1], mounted))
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
