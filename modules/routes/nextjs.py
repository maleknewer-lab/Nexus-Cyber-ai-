"""
Entry points of Next.js applications.

* ``app/**/route.ts``: one route per exported method;
* ``pages/api/**``: one route per method the handler looks at;
* server actions (``'use server'``): functions that any client can call with a
  POST request, also when the page that uses them is protected;
* ``middleware.ts`` or ``proxy.ts`` (its name since Next.js 16) with its matcher.

A project may hold several applications (a monorepo). Each folder with a Next.js
configuration or dependency counts as one.

Next.js has no chain of middleware per route. A handler usually calls a helper
such as ``auth()`` or ``requireUser()``; these calls are treated as the steps
before it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence, Set, Tuple

from modules.routes.base import Call, Facts, Route, RouteMap, RouteReader, Snippet
from modules.routes.js_source import CALLED, EXTENSIONS, SKIP_DIRS, Project, SourceFile, close, mask, split

_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
_ROUTE_FILE = re.compile(r"^route\.[cm]?[jt]sx?$")
_USE_SERVER = re.compile(r"""^\s*(['"])use server\1""")
_CHECK_CALL = re.compile(
    r"(?<![\w$.])((?:[\w$]+\.)*[\w$]*(?:auth(?!or(?!i))|session|current_?user|get_?user|login|logged|token|admin|role|"
    r"permission|protect|guard|require|ensure|assert|owner|access|allowed)[\w$]*)\s*\(", re.IGNORECASE)
_WRITES = re.compile(
    r"\breq(?:uest)?\.body\b|\.(?:create|update|upsert|delete|insert|save|destroy|remove)\w*\s*\(", re.IGNORECASE)
_PATH_CONDITION = re.compile(r"pathname|createRouteMatcher|\bauthorized\b")
_RPC = re.compile(r"trpc|graphql", re.IGNORECASE)


class _NextProject(Project):
    extensions = (*EXTENSIONS, ".tsx", ".jsx")

    def skips(self, folder: Path) -> bool:
        name = folder.name.lower()
        if name.startswith(".") or name in ("node_modules", "__tests__", "__mocks__"):
            return True
        # Below app/ and pages/ a folder is a piece of the address: /api/build, /api/test.
        return name in SKIP_DIRS and not {"app", "pages"} & set(folder.relative_to(self.root).parts)


@dataclass
class _Gate:
    """middleware.ts / proxy.ts"""

    call: Call
    matchers: List[re.Pattern]
    conditional: bool

    def covers(self, path: str) -> bool:
        concrete = re.sub(r":\w+\*?\??", "x", path)
        return any(m.fullmatch(concrete) for m in self.matchers)


class NextReader(RouteReader):
    framework = "Next.js"

    def read(self, root: Path) -> RouteMap:
        root = Path(root).resolve()
        apps = _applications(root)
        out = RouteMap()
        if not apps:
            return out
        project = _NextProject(root)
        gates = {app: _gate(project, app) for app in apps}
        for path in sorted(project._paths):
            f = project.file(path)
            owners = [app for app in apps if path.is_relative_to(app)]
            if f is None or not owners:
                continue
            app = max(owners, key=lambda a: len(a.parts))
            parts = path.relative_to(app).parts
            if parts[0] == "src":
                parts = parts[1:]
            if parts and parts[0] == "app" and _ROUTE_FILE.match(path.name):
                found = _app_routes(f, parts[1:-1])
            elif parts[:2] == ("pages", "api"):
                found = _pages_api(f, [*parts[1:-1], path.name.split(".")[0]])
            else:
                found = []
            for route in found:
                _add_gate(route, gates[app])
            out.routes += found + _actions(f)
        rpc = sorted({r.path for r in out.routes if _RPC.search(r.path)})
        if rpc:
            out.gaps.append(f"{', '.join(rpc)}: one address for many tRPC/GraphQL operations. "
                            "The checks of the single operations were not read.")
        return out


def _applications(root: Path) -> List[Path]:
    """Folders that are a Next.js application."""
    found = []

    def visit(folder: Path, depth: int) -> None:
        try:
            entries = list(folder.iterdir())
        except OSError:
            return
        names = {e.name for e in entries}
        is_next = any(n.startswith("next.config.") for n in names)
        if not is_next and "package.json" in names:
            try:
                is_next = bool(re.search(r'"next"\s*:', (folder / "package.json").read_text(
                    encoding="utf-8", errors="replace")))
            except OSError:
                pass
        if is_next and any((folder / d).is_dir() for d in ("app", "pages", "src/app", "src/pages")):
            found.append(folder)
        if depth:
            for e in entries:
                if e.is_dir() and not e.is_symlink() and not e.name.startswith(".") and e.name not in SKIP_DIRS:
                    visit(e, depth - 1)

    visit(root, 3)
    return found


def _address(parts) -> Optional[str]:
    """``("(shop)", "orders", "[id]")`` -> ``/orders/:id``; None for private folders."""
    out = []
    for part in parts:
        if part.startswith("_"):
            return None
        if (part.startswith("(") and part.endswith(")")) or part.startswith("@"):
            continue
        m = re.fullmatch(r"(\[)?\[(\.\.\.)?([^\]]+)\]\]?", part)
        out.append(f":{re.sub(r'[^0-9A-Za-z_]', '_', m.group(3))}{'*' if m.group(2) else ''}" if m else part)
    return "/" + "/".join(out)


# ---- handlers ------------------------------------------------------------------

# A helper that stops the request itself, by its name.
_STOPS = re.compile(r"^(?:with|require|ensure|assert|protect|guard|verify|check|authorize|must)", re.IGNORECASE)
_ROLE_NAME = re.compile(r"admin|role|permission|owner|access", re.IGNORECASE)
_REFUSES = re.compile(r"\b40[13]\b|unauthori[sz]ed|unauthenticated|forbidden|\bthrow\b|redirect\s*\(|notFound\s*\(", re.IGNORECASE)
_NO_LOGIN = re.compile(r"\b401\b|unauthori[sz]ed|unauthenticated|not (?:logged|signed) in", re.IGNORECASE)
_WHO = r"[\w$.?]*(?:session|user|auth|token|claims|account|viewer|profile)[\w$]*(?:\??\.[\w$]+)*"
# if (!session?.user) ... ; if (session) { ... }
_LOGIN_GUARD = re.compile(rf"\bif\s*\(\s*!\s*{_WHO}(?:\s*\|\|\s*!\s*{_WHO})*\s*\)|\bif\s*\(\s*{_WHO}\s*(?:\)|&&|===?\s*(?:null|undefined))",
                          re.IGNORECASE)
_ROLE_GUARD = re.compile(r"\bif\s*\([^;{}]*(?:\brole|\.role|is_?admin|permission|\bcan[A-Z(])", re.IGNORECASE)
_VALUE = r"(?:await\s+)?"
_ASKS_WHO = re.compile(r"\b(?:auth|(?:get_?)?(?:server_?)?(?:session|(?:current_?)?user|jwt))\s*\(|\bcookies\s*\(|\bjwt\w*\.", re.IGNORECASE)
_LOGIN_WORD = re.compile(r"auth(?!or(?!i))|session|user|login|logged|admin|role|permission", re.IGNORECASE)
# What stands before a call that may be skipped: if (x) await requireUser(); x && requireUser(); x ? a : requireUser()
_SKIPPABLE = re.compile(r"(?:\bif\s*\([^;{}]*\)|\belse|&&|\|\||\?\??|:)\s*(?:await\s+|return\s+)*$")
_GUARD_DEPTH = 4


def _step(f: SourceFile, name: str, guarded: bool) -> Call:
    """A helper the handler calls. ``guarded``: the handler acts on a missing login."""
    body, last = f.definition(name), name.rsplit(".", 1)[-1]
    stops = bool(_REFUSES.search(body)) if body else bool(_STOPS.match(last))
    role = stops and bool(_ROLE_NAME.search(last) or _ROLE_GUARD.search(body))
    return Call(name + "()", body, checks_login=stops or guarded, checks_role=role)


def _called_always(code: str) -> List[str]:
    """Functions that ``code``, the source of one function, calls on every run, as far as can be seen."""
    plain, out = mask(code)[0], []
    for m in CALLED.finditer(plain):
        before = plain[:m.start()]
        if before.count("{") - before.count("}") <= 1 and not _SKIPPABLE.search(before):
            out.append(m.group(1))
    return list(dict.fromkeys(out))


def _guard(f: SourceFile, name: str, depth: int = _GUARD_DEPTH) -> Optional[Call]:
    """
    ``name`` as a login check, if its code stops a visitor without a login, itself
    or in a function it always calls: ``load(form)`` that starts with ``requireUser()``.
    """
    owner, body = f.locate(name)
    last = name.rsplit(".", 1)[-1]
    if not body:
        known = _STOPS.match(last) and _LOGIN_WORD.search(last)
        return Call(name + "()", checks_login=True, checks_role=bool(_ROLE_NAME.search(last))) if known else None
    refuses = bool(_REFUSES.search(body))
    role = refuses and bool(_ROLE_GUARD.search(body))
    login = refuses and bool(_LOGIN_GUARD.search(body)) and bool(_ASKS_WHO.search(body))
    # A try block may swallow the refusal of what it calls.
    if depth and not re.search(r"\bcatch\b", body):
        for inner in _called_always(body):
            found = _guard(owner, inner, depth - 1) if inner != name and owner._knows(inner) else None
            if found:
                login, role = True, role or bool(found.checks_role)
    return Call(name + "()", body, checks_login=True, checks_role=role) if login else None


def _route(f: SourceFile, method: str, path: str, pos: int, text: str, body: str,
           arguments: Sequence[str] = (), origin: Optional[Tuple[SourceFile, str]] = None) -> Route:
    """
    ``text`` is the exported expression, ``body`` the code that answers, ``origin``
    the file and the definition they come from.
    """
    names = [n for n in dict.fromkeys(_CHECK_CALL.findall(body)) if n not in ("function", path)]
    # export const POST = withAuth(async (req) => ...)
    wrapper = re.match(r"\s*([\w$]+(?:\.[\w$]+)*)\s*\(", text)
    if wrapper and wrapper.group(1) not in ("async", "function", *names):
        names.insert(0, wrapper.group(1))
    guarded = bool(_LOGIN_GUARD.search(body))
    steps = [_step(f, name, guarded) for name in names]
    # Checks that sit deeper: context(form) -> requirePath() -> requireUser().
    seen = {s.name for s in steps if s.checks_login and s.checks_role}
    deeper = [_guard(f, name) for name in _called_always(body) if name not in seen and name != path and f._knows(name)]
    replaced = {c.name: c for c in deeper if c}
    steps = [replaced.pop(s.name, s) for s in steps] + list(replaced.values())
    role = bool(_ROLE_GUARD.search(body) and _REFUSES.search(body))
    handler = Call("handler", body, checks_login=role or bool(_NO_LOGIN.search(body)), checks_role=role)
    return Route(method, path, f.rel, f.line(pos), [s for s in steps if s.checks_login or s.checks_role], handler,
                 framework="Next.js", facts=_facts(path, body, names, arguments) if body else None,
                 trace=lambda: _trace(*(origin or (f, body)), text))


def _names(pattern: str) -> List[str]:
    """Variables that ``x`` or ``{ data: { x }, y: z = 1 }`` declares."""
    return re.findall(r"([\w$]+)\s*(?=[,}=]|$)", re.sub(r"=\s*[^,}]+", "", pattern))


def _facts(path: str, body: str, helpers: Sequence[str], arguments: Sequence[str]) -> Facts:
    declared = [(m.start(), m.end(), m.group(1), body[m.end():m.end() + 300].split(";")[0].split("\n")[0])
                for m in re.finditer(r"\b(?:const|let|var)\s+(\{[^=;]*\}|[\w$]+)\s*(?::[^=\n]+)?=(?!=)\s*", body)]

    # Variables that hold the current user, and what is left when they are only set and tested.
    who: Set[str] = set()
    rest = list(body)
    for start, end, pattern, value in declared:
        source = re.match(rf"{_VALUE}([\w$]+(?:\.[\w$]+)*)", value)
        if source and (source.group(1) in helpers or source.group(1).split(".")[0] in who):
            who |= set(_names(pattern)) - {"error"}
            rest[start:end + len(value)] = " " * (end + len(value) - start)
    used = _LOGIN_GUARD.sub(" ", "".join(rest))
    # "userId: x" names a column; "user.id" and "{ userId }" use the variable.
    identity = any(re.search(rf"(?<![\w$.]){re.escape(n)}\b(?!\s*:)", used) for n in who) or bool(
        re.search(r"\breq(?:uest)?\.(?:user|auth)\b", used))

    # Variables that hold the input as sent. Those that went through a schema only keep known fields.
    raw = {a for a in arguments if not _ID.search(a)}
    checked: Set[str] = set()
    fields: Set[str] = set(arguments)
    for _, end, pattern, value in declared:
        names = set(_names(pattern))
        literal = value.startswith("{")
        if literal:
            value = _literal(body, end)  # often over several lines
        is_input = re.search(r"\breq(?:uest)?\.(?:json|formData)\s*\(|\breq(?:uest)?\.body\b|\breq(?:uest)?\.query\b", value)
        origin = is_input or any(re.search(rf"(?<![\w$.]){re.escape(v)}\b", value) for v in raw | checked)
        if not origin or re.search(r"\b(?:create|find|update|insert|delete|select|query|fetch)\w*\s*\(", value):
            continue
        if pattern.startswith("{") and names != {"data"}:
            fields |= names
        elif literal and not any(
                re.search(rf"\.\.\.\s*{re.escape(v)}\b", value) for v in raw | {"req.body"}):
            checked |= names  # { ...checkedFields, active }: only known names get in
        elif re.search(r"parse|valid|pick", value, re.IGNORECASE):
            checked |= names
        elif not is_input and not any(re.search(rf"(?<![\w$.]){re.escape(v)}\b", value) for v in raw):
            checked |= names  # made from checked values only
        else:
            raw |= names
    for name in raw | checked:
        fields |= set(re.findall(rf"(?<![\w$.]){re.escape(name)}(?:\.data)?\??\.(\w+)\b(?!\s*\()", body))
    fields |= set(re.findall(r"\.get\(\s*['\"](\w+)['\"]\s*\)", body))
    fields |= set(re.findall(r"\breq(?:uest)?\.(?:body|query)\??\.(\w+)", body))
    fields -= {"data", "success", "error"}

    ids = [p for p in re.findall(r":(\w+)", path) if _ID.search(p) or f":{p}*" in path]
    ids += sorted(n for n in fields if _ID.search(n) and n not in ids)
    whole = "|".join(re.escape(n) for n in raw | {"req.body"} if not re.search(
        rf"(?:parse|validate)\w*\(\s*{re.escape(n)}\b", body))
    saves = bool(whole) and bool(re.search(
        rf"\b(?:data|set|\$set|values)\s*:\s*(?:{whole})\s*[,}})]|\.\.\.(?:{whole})\s*[,}})]|"
        rf"\.(?:create|insert|update|upsert|set|values)\w*\(\s*(?:[^(){{}},]+,\s*)?(?:{whole})\s*[,)]", body))
    return Facts(ids=ids, fields=fields, uses_identity=identity, saves_whole_input=saves)


def _literal(body: str, start: int) -> str:
    return body[start:close(mask(body)[0], start) + 1]


_ID = re.compile(r"^(?:id|_id|uuid|slug)$|(?:Id|_id|ID|Uuid)$")


def _expression(definition: str, name: str) -> str:
    """The value in ``export const NAME = value``."""
    m = re.match(rf"(?:(?:const|let|var)\s+{re.escape(name)}\s*(?::[^=\n]+)?=|module\.exports\s*=|export\s+default\b)\s*", definition)
    return definition[m.end():] if m else ""


def _wrapped(expression: str) -> List[str]:
    """The names in ``withAuth(handler)``, which shows no code itself."""
    if "=>" in expression or re.search(r"\bfunction\b", expression) or not expression:
        return []
    args = re.findall(r"(?<![\w$.])[\w$]+(?:\.[\w$]+)*", expression[:300])
    return list(dict.fromkeys(args[1:] if "(" in expression else args))


def _with_named_handler(f: SourceFile, expression: str, definition: str) -> str:
    if "=>" in expression or re.search(r"\bfunction\b", expression) or not expression:
        return definition
    return "\n".join(filter(None, map(f.definition, _wrapped(expression))))


def _trace(f: SourceFile, definition: str, expression: str) -> List[Snippet]:
    return f.trace(*_wrapped(expression), definition)


def _app_routes(f: SourceFile, folders) -> List[Route]:
    path = _address(folders)
    if path is None:
        return []
    found = []
    for m in re.finditer(r"\bexport\s+(?:async\s+)?(?:function\s*\*?\s*|const\s+|let\s+|var\s+)(\w+)", f.code):
        if m.group(1) in _METHODS:
            found.append((m.group(1), m.group(1), m.start()))
    # export { handler as GET, handler as POST };  export const { GET, POST } = handlers
    for m in re.finditer(r"\bexport\s*(?:const\s*)?\{([^}]*)\}", f.code):
        for item in m.group(1).split(","):
            names = re.split(r"\s+as\s+|\s*:\s*", item.strip())
            if names[-1] in _METHODS:
                found.append((names[-1], names[0], m.start()))
    routes = []
    for method, name, pos in found:
        owner, definition = f.locate(name)
        expression = _expression(definition, name)
        routes.append(_route(f, method, path, pos, expression, _with_named_handler(owner, expression, definition),
                             origin=(owner, definition)))
    return routes


def _pages_api(f: SourceFile, parts) -> List[Route]:
    if parts[-1] == "index":
        parts = parts[:-1]
    path = _address(parts)
    m = re.search(r"\bexport\s+default\b|\bmodule\.exports\s*=", f.code)
    if path is None or m is None:
        return []
    owner, definition = f._default(2)
    expression = _expression(definition, "")
    body = _with_named_handler(owner, expression, definition)
    named = re.findall(r"""\bmethod\s*(?:===?|!==?)\s*['"](\w+)['"]|\bcase\s+['"](\w+)['"]""", body)
    methods = [x for x in dict.fromkeys(a or b for a, b in named) if x in _METHODS]
    if not methods:
        # Nothing restricts the method, so a handler that writes does so for all.
        methods = ["ALL" if _WRITES.search(body) else "GET"]
    return [_route(f, method, path, m.start(), expression, body, origin=(owner, definition)) for method in methods]


# ---- server actions ----------------------------------------------------------------

def _actions(f: SourceFile) -> List[Route]:
    starts: List[Tuple[str, int, int, str]] = []  # name, position, "(" of the parameters, definition
    if _USE_SERVER.match(f.text):
        for m in re.finditer(r"\bexport\s+(?:default\s+)?async\s+function\s+([\w$]+)\s*(?:<[^()]*>)?\(|"
                             r"\bexport\s+const\s+([\w$]+)\s*(?::[^=\n]+)?=\s*", f.code):
            name = m.group(1) or m.group(2)
            starts.append((name, m.start(), f.code.find("(", m.end() - 1), f._define(name)))
    else:
        for m in re.finditer(r"""\{\s*(['"])use server\1""", f.text):
            head = f.code[max(0, m.start() - 400):m.start()]
            named = list(re.finditer(r"\bfunction\s+([\w$]+)\s*\(|\b(?:const|let)\s+([\w$]+)\s*=\s*async\s*\(", head))
            name = (named[-1].group(1) or named[-1].group(2)) if named else "(inline)"
            begin = m.start() - len(head) + named[-1].start() if named else m.start()
            opening = m.start() - len(head) + named[-1].end() - 1 if named else -1
            starts.append((name, begin, opening, f.text[begin:close(f.code, m.start()) + 1]))
    routes = []
    for name, pos, opening, definition in starts:
        arguments = []
        if opening >= 0:
            for a, b in split(f.code, opening + 1, close(f.code, opening)):
                piece = f.code[a:b]
                arguments += re.findall(r"([\w$]+)\s*(?=[,}=])", piece.split("}")[0] + "}") if piece.startswith("{") \
                    else re.findall(r"^[\w$]+", piece)
        routes.append(_route(f, "ACTION", name, pos, _expression(definition, name), definition, arguments=arguments))
    return routes


# ---- middleware.ts / proxy.ts --------------------------------------------------------

def _gate(project: _NextProject, app: Path) -> Optional[_Gate]:
    for folder in (app, app / "src"):
        for stem in ("proxy", "middleware"):
            for ext in project.extensions:
                f = project.file(folder / (stem + ext)) if folder / (stem + ext) in project._paths else None
                if f is None:
                    continue
                body = f.text
                # The helper it calls, e.g. updateSession(request), may hold the check.
                body += "".join("\n" + f.definition(n) for n in dict.fromkeys(_CHECK_CALL.findall(body)))
                ready_made = re.search(r"next-auth/middleware", body)
                call = Call(f.path.name, body, checks_role=False, checks_login=bool(
                    ready_made or _NO_LOGIN.search(body) or _LOGIN_GUARD.search(body) and _REFUSES.search(body)))
                # Auth.js: "export { auth as middleware }" lets everyone through unless told otherwise.
                conditional = bool(_PATH_CONDITION.search(body)) or bool(
                    re.search(r"\bauth\s+as\s+(?:middleware|proxy|default)\b|\bclerkMiddleware\b", body))
                return _Gate(call, _matchers(f), conditional)
    return None


def _matchers(f: SourceFile) -> List[re.Pattern]:
    m = re.search(r"\bmatcher\s*:\s*", f.code)
    if m is None:
        return [re.compile(".*")]
    if f.code[m.end()] == "[":
        value = f.text[m.end():close(f.code, m.end()) + 1]
    else:
        value = f.text[m.end():].split("\n")[0]
    # {source: '/x', has: [...]} applies under conditions; only its source is an address.
    out = []
    for text in re.findall(r"""['"`](/[^'"`\n]*)['"`]""", value):
        text = text.replace("\\\\", "\\")
        pattern = re.sub(r"/:\w+\*", "(?:/[^/]+)*", text)
        pattern = re.sub(r"/:\w+\+", "(?:/[^/]+)+", pattern)
        pattern = re.sub(r"/:\w+\?", "(?:/[^/]+)?", pattern)
        pattern = re.sub(r":\w+(?=\()", "", pattern)
        pattern = re.sub(r"(?<!\?):\w+", "[^/]+", pattern)
        try:
            out.append(re.compile(pattern))
        except re.error:
            continue
    return out


def _add_gate(route: Route, gate: Optional[_Gate]) -> None:
    if gate is None or not gate.covers(route.path):
        return
    if not gate.call.checks_login and not gate.conditional:
        return
    if gate.conditional:
        route.unsure = gate.call.text
    else:
        route.middleware.insert(0, gate.call)
