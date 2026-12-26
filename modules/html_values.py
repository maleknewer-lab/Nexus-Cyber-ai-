"""
Can a user write any part of the HTML that React is told to insert?

``{ __html: value }`` is normal for a theme script or an icon. :class:`HtmlValues` follows
the value through the project and says "no" only when it can see every piece of it: fixed
text, a table of fixed texts, or a value that a strict pattern or a type allows.
Anything it cannot follow stays a finding.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import FrozenSet, List

from modules.routes.js_source import SourceFile, close, mask, split
from modules.routes.nextjs import NextProject

_DEPTH, _MAX_STEPS = 12, 300
_NAME = re.compile(r"[A-Za-z_$][\w$]*")
_CONSTANT = re.compile(r"[A-Z][A-Z0-9_]*")
_FUNCTION = re.compile(r"(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*[\w$]*\s*(?:<[^()]*>)?\(")
_ARROW = re.compile(r"(?:const|let|var)\s+[\w$]+\s*=\s*(?:async\s*)?\(")
_EXITS = r"(?:\{\s*)?(?:throw|return\s*(?:null|undefined|['\"]{2})?\s*;)"
Known = FrozenSet[str]


class HtmlValues:
    def __init__(self, root: Path) -> None:
        self.project = NextProject(root)
        self._steps = 0

    def fixed(self, rel: str, line: int) -> bool:
        """Every ``__html`` on this line gets a value no user can write."""
        f = self.project.file((self.project.root / rel).resolve())
        if f is None:
            return False
        spots = [m for m in re.finditer(r"(?<![\w$])__html\s*:", f.code) if f.line(m.start()) == line]
        return bool(spots) and all(self._spot(f, m.end()) for m in spots)

    def _spot(self, f: SourceFile, start: int) -> bool:
        self._steps = 0
        brace = f.code.rfind("{", 0, start)
        end = split(f.code, start, close(f.code, brace))
        return bool(end) and self._safe(f, f.text[start:end[0][1]], start, frozenset(), _DEPTH)

    # ---- expressions --------------------------------------------------

    def _safe(self, f: SourceFile, expr: str, at: int, known: Known, depth: int) -> bool:
        """``at`` is where in the file the expression stands, ``known`` the names already found safe."""
        expr = expr.strip()
        self._steps += 1
        if not expr or depth <= 0 or self._steps > _MAX_STEPS:
            return False
        code = mask(expr)[0]
        again = lambda part, names=known: self._safe(f, part, at, names, depth - 1)  # noqa: E731

        if code[0] == "(" and close(code, 0) == len(code) - 1:
            return self._safe(f, expr[1:-1], at, known, depth)
        question = _top(code, r"\?(?![?.])")
        if question:
            colon = _top(code, r":", question[0].end())
            if not colon:
                return False
            test, yes, no = expr[:question[0].start()], expr[question[0].end():colon[0].start()], expr[colon[0].end():]
            return again(yes, known | self._allowed(f, test)) and again(no)
        for operator in (r"\?\?|\|\|", r"\+(?!\+)"):
            cuts = _top(code, operator)
            if cuts:
                edges = [0, *(x for m in cuts for x in m.span()), len(expr)]
                return all(again(expr[a:b]) for a, b in zip(edges[::2], edges[1::2]))
        if re.fullmatch(r"(['\"])\s*\1|\d+|null|undefined|true|false", code):
            return True
        if re.fullmatch(r"`\s*`", code):
            return all(again(part) for part in _inserted(expr))
        if code.startswith("JSON.stringify(") and close(code, 14) == len(code) - 1:
            return again(expr[15:-1])  # "</script>" in it would end the script
        if code[0] == "[":  # ["fixed", "texts"].join("")
            end = close(code, 0)
            joined = re.match(r"\.join\(", code[end + 1:])
            if not joined or close(code, end + joined.end()) != len(code) - 1:
                return False
            return all(again(expr[a:b]) for a, b in split(code, 1, end)) and again(expr[end + 1 + joined.end():-1] or '","')
        if _NAME.fullmatch(code):
            return code in known or self._variable(f, code, at, known, depth)
        table = re.fullmatch(r"([A-Z][A-Z0-9_]*)\s*(?:\.\s*[\w$]+|\[.*\])", code, re.DOTALL)
        if table:
            return self._table(f, table.group(1))
        call = re.match(r"([A-Za-z_$][\w$]*)\s*\(", code)
        if call and close(code, call.end() - 1) == len(code) - 1:
            args = [again(expr[a:b]) for a, b in split(code, call.end(), len(code) - 1)]
            return self._function(f, call.group(1), args, depth - 1)
        return False

    def _variable(self, f: SourceFile, name: str, at: int, known: Known, depth: int) -> bool:
        if _CONSTANT.fullmatch(name) and self._table(f, name):
            return True
        n = rf"(?<![\w$.]){re.escape(name)}(?![\w$])"
        defined = [m for m in re.finditer(rf"(?<![\w$.])const\s+{re.escape(name)}\s*(?::[^=\n]+)?=(?!=)\s*", f.code) if m.end() <= at]
        if not defined:
            return False
        start, end = defined[-1].span()  # the nearest one; it counts only if its block is still open
        value = f._extent(start, end)[end - start:]
        between = f.code[end + len(value):at]
        depth_there = 0
        for m in re.finditer(r"[{}]", between):
            depth_there += 1 if m.group() == "{" else -1
            if depth_there < 0:
                return False  # the block of the definition has ended
        # The same name for something else: a parameter, or taken out of an object.
        if (re.search(rf"\b(?:const|let|var)\s*(?:[{{\[][^=;]*)?{n}", between)
                or re.search(rf"{n}\s*=>|\([^()]*{n}[^()]*\)\s*(?::[^=;{{]+)?(?:=>|\{{)", between)):
            return False
        return self._safe(f, value, end, known, depth - 1)

    def _table(self, f: SourceFile, name: str) -> bool:
        """``const ICONS = { car: '<path/>' }``: nothing in it is computed or set later."""
        where, found = f.locate(name)
        value = re.match(r"const\s+[\w$]+\s*(?::[^=\n]+)?=\s*", found)
        if value is None or "${" in found or re.search(
                rf"(?<![\w$.]){re.escape(name)}\s*(?:\.[\w$]+|\[[^\]]*\])+\s*[+?|&]*=(?![=>])", where.code):
            return False
        code = mask(re.sub(r"\s*as\s+const\s*$", "", found[value.end():]))[0]
        # What is left without texts and keys: brackets and commas.
        rest = re.sub(r"[\w$]+\s*:", "", re.sub(r"'[^']*'|\"[^\"]*\"|`[^`]*`", "", code))
        return bool(re.fullmatch(r"[\s{}\[\],:\d+]*", rest))

    # ---- functions ----------------------------------------------------

    def _function(self, f: SourceFile, name: str, args: List[bool], depth: int) -> bool:
        """All the function can return is fixed, given which arguments are."""
        where, source = f.locate(name)
        code = mask(source)[0]
        head = _FUNCTION.match(code) or _ARROW.match(code)
        if head is None or "async" in head.group():
            return False
        end = close(code, head.end() - 1)
        base = where.text.find(source)
        params = [source[a:b] for a, b in split(code, head.end(), end)]
        names = [re.match(r"[\w$]*", p).group() for p in params]
        known = {n for n, ok in zip(names, args) if n and ok}
        known |= {n for n, p in zip(names, params) if n and self._few_words(where, p)}
        arrow = re.compile(r"\s*(?::[^=]+)?=>\s*").match(code, end + 1)
        if arrow and code[arrow.end():arrow.end() + 1] != "{":
            return self._safe(where, source[arrow.end():].rstrip("; \n"), base + arrow.end(), frozenset(known), depth)
        start = code.find("{", arrow.end() if arrow else end)
        if start < 0:
            return False
        body, text = code[start:], source[start:]
        for n in names:
            if n and re.search(rf"(?<![\w$.]){re.escape(n)}\s*[+|&?]{{0,2}}=(?!=)|\([^()]*(?<![\w$.]){re.escape(n)}(?![\w$])[^()]*\)\s*=>", body):
                known.discard(n)
            elif n and self._refused(where, n, text):
                known.add(n)
        returned = [m.end() for m in re.finditer(r"(?<![\w$.])return\b", body)]
        return bool(returned) and all(
            self._safe(where, _statement(body, text, at), base + start + at, frozenset(known), depth) for at in returned)

    def _few_words(self, f: SourceFile, param: str) -> bool:
        """``theme: Theme`` where the type is ``"light" | "dark"``."""
        m = re.fullmatch(r"[\w$]+\s*:\s*(.+)", param, re.DOTALL)
        if m is None:
            return False
        kind = m.group(1).strip()
        if re.fullmatch(r"[A-Z][\w$]*", kind):
            path, export = f.imports.get(kind, (None, None))
            other = self.project.file(path) if path else f
            alias = re.search(rf"\btype\s+{re.escape(export or kind)}\s*=\s*([^;\n]+)", other.text) if other else None
            kind = alias.group(1).strip() if alias else ""
        return bool(re.fullmatch(r"\|?\s*(['\"])[\w\- ]*\1(?:\s*\|\s*(['\"])[\w\- ]*\2)*", kind))

    def _refused(self, f: SourceFile, name: str, text: str) -> bool:
        """The function begins with ``if (!STRICT.test(name)) throw ...``."""
        m = re.match(rf"\{{\s*if\s*\(\s*!\s*([\w$]+)\.test\(\s*{re.escape(name)}\s*\)\s*\)\s*{_EXITS}", text)
        return bool(m) and self._strict(f, m.group(1))

    def _allowed(self, f: SourceFile, test: str) -> Known:
        """The name that ``STRICT.test(name)`` allows, for the part behind the "?"."""
        m = re.fullmatch(r"\s*([\w$]+)\.test\(\s*([\w$]+)\s*\)\s*", test)
        return frozenset({m.group(2)}) if m and self._strict(f, m.group(1)) else frozenset()

    @staticmethod
    def _strict(f: SourceFile, name: str) -> bool:
        """A pattern for the whole value, made of letters, digits and a few harmless signs."""
        m = re.search(r"=\s*/\^(.*)\$/([a-z]*)\s*;?\s*$", f.definition(name), re.DOTALL)
        if m is None or set(m.group(2)) - {"i", "u"}:
            return False
        pattern = re.sub(r"\\[dw]|\\[-./#]", "", m.group(1))
        return bool(re.fullmatch(r"[\w\-#(){}\[\],?+*:]*", pattern)) and "|" not in pattern


def _top(code: str, operator: str, start: int = 0) -> List[re.Match]:
    """Matches of an operator outside of brackets and texts."""
    found, depth = [], 0
    pattern = re.compile(rf"(?P<b>[(\[{{])|(?P<e>[)\]}}])|(?P<t>'[^']*'|\"[^\"]*\"|`[^`]*`)|(?P<o>{operator})")
    for m in pattern.finditer(code, start):
        if m.group("b"):
            depth += 1
        elif m.group("e"):
            depth -= 1
        elif m.group("o") and depth == 0:
            # "a ?? b" and "a?.b" are no conditions
            if not (m.group("o") == "?" and code[m.start() - 1:m.start()] == "?"):
                found.append(m)
    return found


def _inserted(template: str) -> List[str]:
    """The expressions in ``${...}`` of a template."""
    out, at = [], 0
    while True:
        at = template.find("${", at)
        if at < 0:
            return out
        if template[at - 1] == "\\":
            at += 2
            continue
        inner = template[at + 1:]
        end = close(mask(inner)[0], 0)
        out.append(inner[1:end])
        at += end + 1


def _statement(code: str, text: str, start: int) -> str:
    depth = 0
    for m in re.compile(r"[(\[{}\]);]").finditer(code, start):
        c = m.group()
        if c in "([{":
            depth += 1
        elif c == ";" and depth == 0:
            return text[start:m.start()]
        elif c in ")]}":
            depth -= 1
            if depth < 0:
                return text[start:m.start()]
    return text[start:]
