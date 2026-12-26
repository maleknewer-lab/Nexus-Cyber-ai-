"""
Reading JavaScript and TypeScript: strings and brackets, imports, definitions.

This is a reader for the usual ways of writing such code, not a parser. It
follows a name to its definition, also into another file of the project.
"""

from __future__ import annotations

import logging
import re
from bisect import bisect_right
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

from modules.routes.base import Call, Snippet

log = logging.getLogger("nexus.authz")

EXTENSIONS = (".js", ".ts", ".mjs", ".cjs", ".mts", ".cts")
SKIP_DIRS = {"node_modules", "bower_components", "dist", "build", "out", "coverage", "vendor",
              "public", "static", "test", "tests", "__tests__", "__mocks__", "e2e", "cypress"}
_SKIP_FILE = re.compile(r"\.(?:min|test|spec|d|bundle|config)\.[cm]?[jt]s$", re.IGNORECASE)
_MAX_FILE_BYTES = 1_000_000


# ---------------------------------------------------------------------------
# Text level: comments, strings and brackets
# ---------------------------------------------------------------------------

_TOKEN = re.compile(r"""//[^\n]*|/\*.*?(?:\*/|\Z)|'(?:\\.|[^'\\\n])*'?|"(?:\\.|[^"\\\n])*"?|`|/""", re.DOTALL)
_REGEX = re.compile(r"/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+/[a-z]*")
_REGEX_BEFORE = re.compile(r"(?:^|=>|[(,=:\[!&|?{};+\-*%~^]|\b(?:return|typeof|case|in|of|do|else))\s*$")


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


def close(code: str, start: int) -> int:
    """Index of the bracket closing the one at ``start`` (or the end of the code)."""
    depth = 0
    for m in re.compile(r"[(\[{}\])]").finditer(code, start):
        depth += 1 if m.group() in _PAIRS else -1
        if depth == 0:
            return m.start()
    return len(code)


def split(code: str, start: int, end: int) -> List[Tuple[int, int]]:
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

_IMPORTS = (
    re.compile(r"\b(?:const|let|var)\s+(?P<name>[\w$]+)(?:\s*:[^=\n]+)?\s*=\s*require\(\s*['\"](?P<path>[^'\"\n]+)['\"]\s*\)(?:\.(?P<member>[\w$]+))?"),
    re.compile(r"\b(?:const|let|var)\s*\{(?P<names>[^}]*)\}\s*=\s*require\(\s*['\"](?P<path>[^'\"\n]+)['\"]\s*\)"),
    re.compile(r"\bimport\s+(?:type\s+)?(?P<name>[\w$]+)?\s*,?\s*(?:\{(?P<names>[^}]*)\})?\s*from\s*['\"](?P<path>[^'\"\n]+)['\"]"),
    re.compile(r"\bimport\s*\*\s*as\s+(?P<name>[\w$]+)\s+from\s*['\"](?P<path>[^'\"\n]+)['\"]"),
    re.compile(r"\bimport\s+(?P<name>[\w$]+)\s*=\s*require\(\s*['\"](?P<path>[^'\"\n]+)['\"]\s*\)"),
)
_REEXPORT = re.compile(r"\bexport\s*(?:\*|\{([^}]*)\})\s*from\s*['\"]([^'\"\n]+)['\"]")
_IDENT = re.compile(r"[\w$]+(?:\.[\w$]+)*")
CALLED = re.compile(r"(?<![\w$.])([\w$]+(?:\.[\w$]+)*)\s*(?:<[^()<>]*>)?\(")
_PARSES = re.compile(r"\.(?:safe)?(?:parse|validate)(?:Async|Sync)?$", re.IGNORECASE)
_SCHEMA = re.compile(r"(?<![\w$.])[\w$]*[sS]chema\b(?!\s*[.:])")
_KEYWORDS = {"if", "for", "while", "switch", "catch", "function", "return", "await", "async", "super", "typeof"}
_TRACE_DEPTH, _MAX_TRACE = 4, 40
# "@/*": ["./src/*"] in tsconfig.json
_ALIAS = re.compile(r'"([^"*\n]+/)\*"\s*:\s*\[\s*"([^"*\n]*)\*"')


class SourceFile:
    def __init__(self, project: "Project", path: Path) -> None:
        self.project, self.path = project, path
        self.rel = path.relative_to(project.root).as_posix()
        self.code, self.text = mask(path.read_text(encoding="utf-8", errors="replace"))
        self._lines = [m.start() for m in re.finditer("\n", self.code)]
        self.imports: Dict[str, Tuple[Path, Optional[str]]] = {}  # name -> (file, export)
        self._read_imports()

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

    def _slice(self, span: Tuple[int, int]) -> str:
        return " ".join(self.text[span[0]:span[1]].split())[:60]

    # ---- code behind a name -------------------------------------------

    def call(self, span: Tuple[int, int]) -> Call:
        text = self.text[span[0]:span[1]]
        code = self.code[span[0]:span[1]]
        if "=>" in code or re.search(r"\bfunction\b", code):
            return Call(text, text)
        # wrap(controller.method): look behind every name in it.
        bodies = [self.definition(name) for name in dict.fromkeys(_IDENT.findall(code))]
        return Call(text, "\n".join(b for b in bodies if b))

    def calls(self, span: Tuple[int, int], hops: int = 2) -> List[Call]:
        """Like :meth:`call`, with ``[a, b]`` and names of such arrays taken apart."""
        text = self.text[span[0]:span[1]]
        if text.startswith("["):
            return [c for item in split(self.code, span[0] + 1, span[1] - 1) for c in self.calls(item)]
        joined = re.match(r"[\w$.]+?(?=\.concat\()", text)
        if joined and hops and close(self.code, span[0] + joined.end() + 7) == span[1] - 1:
            # middlewares.concat([authenticate, authorize])
            parts = [(span[0], span[0] + joined.end()), *split(self.code, span[0] + joined.end() + 8, span[1] - 1)]
            return [c for part in parts for c in self.calls(part, hops - 1)]
        if re.fullmatch(r"(?:\.\.\.)?[\w$]+", text):
            name = text.lstrip(".")
            array = re.search(rf"\b(?:const|let|var)\s+{re.escape(name)}\s*(?::[^=\n]+)?=\s*\[", self.code)
            if array:
                inner = (array.end(), close(self.code, array.end() - 1))
                return [self.call(item) for item in split(self.code, *inner)]
        if hops and _IDENT.fullmatch(text) and "." in text:
            # middleware.admin, in its file: module.exports.admin = [authenticate, authorize]
            other, body = self.locate(text)
            array = re.match(r"[\w$.\s]*(?::[^=\n]+)?=\s*\[", body)
            if array:
                start = other.text.find(body) + array.end()
                items = split(other.code, start, close(other.code, start - 1))
                return [c for item in items for c in other.calls(item, hops - 1)]
        return [self.call(span)]

    def definition(self, dotted: str, hops: int = 2) -> str:
        """Source of the function ``dotted`` refers to, "" if it cannot be found."""
        return self.locate(dotted, hops)[1]

    def locate(self, dotted: str, hops: int = 2) -> Tuple["SourceFile", str]:
        """Like :meth:`definition`, with the file it is in."""
        head, _, member = dotted.partition(".")
        member, _, deeper = member.partition(".")
        if deeper and deeper not in ("bind", "call", "apply"):
            # auth.session.check: what "session" is says nothing about "check" unless it holds it.
            where, found = self.locate(f"{head}.{member}", hops)
            holds = re.search(rf"(?<![\w$.]){re.escape(deeper.split('.')[0])}\s*(?:[(:=,}}]|\.\s*bind)", found)
            return (where, found) if holds else (self, "")
        if head == "this":
            head, member = member, ""
        instance = re.search(rf"\b{re.escape(head)}\s*(?::[^=\n]+)?=\s*new\s+([\w$]+)", self.code)
        if instance and member:
            head = instance.group(1)
        if head in self.imports and hops:
            path, export = self.imports[head]
            other = self.project.file(path)
            if other is None:
                return self, ""
            wanted = member if member not in ("", "bind", "call", "default") else (export or "")
            return other._exported(wanted, hops - 1) if wanted else other._default(hops - 1)
        return self, self._define(member or head)

    def _exported(self, name: str, hops: int) -> Tuple["SourceFile", str]:
        found = self._define(name)
        if found or not hops:
            return self, found
        # index.ts that only passes on: export { a } from './a'; export * from './b'
        for m in _REEXPORT.finditer(self.text):
            names = {re.split(r"\s+as\s+", n.strip())[-1]: re.split(r"\s+as\s+", n.strip())[0]
                     for n in (m.group(1) or "").split(",")}
            path = self.project.resolve(self.path, m.group(2)) if m.group(1) is None or name in names else None
            other = self.project.file(path) if path else None
            where, found = other._exported(names.get(name, name), hops - 1) if other else (self, "")
            if found:
                return where, found
        return self, ""

    def _define(self, name: str) -> str:
        n = re.escape(name)
        m = (re.search(rf"\bfunction\s*\*?\s*{n}\s*(?:<[^()]*>)?\(", self.code)
             or re.search(rf"(?:\b(?:const|let|var)\s+|\bexports\.|\bthis\.|\b[\w$]+\.prototype\.){n}\s*(?::[^=\n]+)?=(?![=>])", self.code)
             or re.search(rf"^[ \t]*(?:(?:public|private|protected|static|async|readonly)\s+)*{n}\s*(?:<[^()]*>)?\((?=[^;]*?\)\s*(?::[^{{;=]*)?\{{)", self.code, re.MULTILINE)
             or re.search(rf"^[ \t]*(?:(?:public|private|protected|static|readonly)\s+)*{n}\s*(?::\s*(?=async\b|function\b|\(|[\w$.]+\()|=(?![=>]))", self.code, re.MULTILINE))
        return self._extent(m.start(), m.end()) if m else ""

    def _default(self, hops: int) -> Tuple["SourceFile", str]:
        m = re.search(r"\b(?:module\.exports\s*=(?!=)|export\s+default\b)\s*", self.code)
        if m is None:
            return self, ""
        name = re.match(r"([\w$]+)\s*(?:;|\n|$)", self.code[m.end():])
        if name and hops:
            return self.locate(name.group(1), hops)
        return self, self._extent(m.start(), m.end())

    # ---- code behind a route ------------------------------------------

    def trace(self, *roots: str) -> List[Snippet]:
        """
        ``roots`` (code of this file, or names used in it) and the project functions
        they call, directly or through others. Calls on objects this reader does not
        know, such as an ORM model, are left out rather than guessed.
        """
        queue: List[Tuple[SourceFile, str, int]] = []
        for root in roots:
            simple = _IDENT.fullmatch(root.strip())
            queue.append((*(self.locate(root.strip()) if simple else (self, root)), 0))
        seen, out = set(), []
        while queue and len(out) < _MAX_TRACE:
            f, code, depth = queue.pop(0)
            if not code or (f.rel, code) in seen:
                continue
            seen.add((f.rel, code))
            out.append(Snippet(f.rel, f.line(max(f.text.find(code), 0)), code))
            if depth < _TRACE_DEPTH:
                names = CALLED.findall(mask(code)[0])
                # Body.parse(input), validate(transferSchema): the schema holds the checks.
                schemas = [n.rsplit(".", 1)[0] for n in names if _PARSES.search(n)] + _SCHEMA.findall(code)
                known = [n for n in names if f._knows(n)] + schemas
                queue += [(*f.locate(n), depth + 1) for n in dict.fromkeys(known)]
        return out

    def trace_argument(self, span: Tuple[int, int]) -> List[Snippet]:
        """:meth:`trace` for ``(req, res) => {...}`` or ``wrap(controller.method)``."""
        code = self.code[span[0]:span[1]]
        if "=>" in code or re.search(r"\bfunction\b", code):
            return self.trace(self.text[span[0]:span[1]])
        return self.trace(*reversed(_IDENT.findall(code)))  # the wrapper last

    def _knows(self, dotted: str) -> bool:
        head, _, member = dotted.partition(".")
        if not member or head == "this" or head in self.imports:
            return head not in _KEYWORDS
        return bool(re.search(rf"\bclass\s+{re.escape(head)}\b|\b{re.escape(head)}\s*(?::[^=\n]+)?=\s*(?:\{{|new\s)", self.code))

    def _extent(self, start: int, after: int) -> str:
        if self.code[after - 1] == "(":  # function or method: the body follows the parameters
            brace = self.code.find("{", close(self.code, after - 1))
            return self.text[start:close(self.code, brace) + 1] if brace >= 0 else ""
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
    #: What :meth:`file` returns, and which files count.
    file_type = SourceFile
    extensions = EXTENSIONS

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).resolve()
        self._aliases: Dict[Path, List[Tuple[str, Path]]] = {}
        self._files: Dict[Path, Optional[SourceFile]] = {}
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
                if not self.skips(entry):
                    yield from self._walk(entry)
            elif entry.suffix in self.extensions and not _SKIP_FILE.search(entry.name):
                if entry.stat().st_size <= _MAX_FILE_BYTES:
                    yield entry

    def skips(self, folder: Path) -> bool:
        return folder.name.startswith(".") or folder.name.lower() in SKIP_DIRS

    def file(self, path: Path) -> Optional[SourceFile]:
        if path not in self._files:
            self._files[path] = None  # also ends import cycles
            try:
                self._files[path] = self.file_type(self, path)
            except OSError as exc:
                log.warning("Cannot read %s: %s", path, exc)
        return self._files[path]

    def resolve(self, importer: Path, spec: str) -> Optional[Path]:
        """The project file an import refers to; None for packages."""
        if spec.startswith("."):
            bases = [importer.parent / spec]
        else:
            bases = [folder / spec[len(prefix):] for prefix, folder in self._aliases_for(importer.parent)
                     if spec.startswith(prefix)]
        for base in bases:
            base = Path(*base.parts)
            stem = base.with_suffix("") if base.suffix in self.extensions else base
            candidates = [base, *(stem.with_name(stem.name + e) for e in self.extensions),
                          *(base / f"index{e}" for e in self.extensions)]
            for candidate in candidates:
                candidate = candidate.resolve()
                if candidate in self._paths:
                    return candidate
        return None

    def _aliases_for(self, folder: Path) -> List[Tuple[str, Path]]:
        """Import prefixes such as ``@/``, from the package the folder belongs to."""
        if folder not in self._aliases:
            if folder == self.root or not folder.is_relative_to(self.root) or (folder / "package.json").is_file():
                found = []
                for name in ("tsconfig.json", "jsconfig.json"):
                    try:
                        text = (folder / name).read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    found += [(m.group(1), folder / m.group(2)) for m in _ALIAS.finditer(text)]
                self._aliases[folder] = found + [(p, folder / d) for p in ("@/", "~/") for d in ("src", ".")]
            else:
                self._aliases[folder] = self._aliases_for(folder.parent)
        return self._aliases[folder]
