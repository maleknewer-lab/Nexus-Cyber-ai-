"""
What the code around a finding says about it, for JavaScript and TypeScript.

A semgrep rule sees one place. Whether that place matters can depend on the rest of
the project, which :class:`CodeContext` looks at:

* :meth:`~CodeContext.sample_reason`: the file is a code sample that no program runs;
* :meth:`~CodeContext.major_version`: which version of a package the code uses;
* :meth:`~CodeContext.html_fixed`: no user can write any part of the HTML given to React;
* :meth:`~CodeContext.slash_refused`: a file name was checked for "/" before its use;
* :meth:`~CodeContext.generated`: a bundler wrote the file;
* :meth:`~CodeContext.hash_use`: a hash that names or compares content and protects nothing;
* :meth:`~CodeContext.decides_nothing`: a comparison in a step that lets every request pass;
* :meth:`~CodeContext.only_times_read`: of a decoded token, only its times are used;
* :meth:`~CodeContext.made_here`: a value put together from the program's own numbers and texts.

All answer "no" when in doubt, since a "yes" takes a finding out of the open ones.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Dict, List, Optional, Set

from modules.html_values import HtmlValues
from modules.routes.js_source import close, mask

log = logging.getLogger("nexus.analysis")

_CODE = {".js", ".ts", ".mjs", ".cjs", ".mts", ".cts", ".jsx", ".tsx"}
_NAMES_FILES = _CODE | {".html", ".htm", ".ejs", ".pug", ".hbs", ".vue", ".svelte", ".php", ".yml", ".yaml", ".toml", ".sh"}
# Settings can name a file to load. Other JSON is data, such as a list of all files.
_SETTINGS = re.compile(r"(?:package|bower|manifest|[jt]sconfig.*|angular|project|workspace|nodemon|ormconfig|.*config|\..*rc)\.json$", re.I)
_SKIP_DIRS = {"node_modules", "bower_components", ".git", "dist", "build", "coverage", ".next"}
_MAX_BYTES = 1_000_000

_LOADS = re.compile(r"\brequire\s*\(|^\s*import\b|\bimport\s*\(|\bfrom\s+['\"]", re.MULTILINE)
# Scripts of a page share names in ways that show nowhere: bundled by pattern, or
# defined by a library.
_IN_BROWSER = re.compile(r"(?<![\w$.])(?:window|document|jQuery|\$|define)\s*[.(]")
_USED = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:\??\.(?![.\d])|\()")
_NAME = r"(?<![\w$.]){0}(?![\w$])"
_KEYWORDS = {"if", "for", "while", "switch", "catch", "function", "return", "typeof", "new", "await", "async", "super",
             "this", "import", "require", "case", "do", "else", "in", "of", "void", "delete", "throw", "yield",
             "constructor", "get", "set", "static", "instanceof", "with"}
# Names a file may use without defining them: the language, Node.js, browsers, and
# libraries that pages load with a <script> tag.
_GLOBALS = set("""
Array ArrayBuffer Atomics BigInt Boolean DataView Date Error EvalError Float32Array Float64Array Function Infinity Int16Array
Int32Array Int8Array Intl JSON Map Math NaN Number Object Promise Proxy RangeError ReferenceError Reflect RegExp Set
SharedArrayBuffer String Symbol SyntaxError TypeError URIError Uint16Array Uint32Array Uint8Array WeakMap WeakRef WeakSet
decodeURI decodeURIComponent encodeURI encodeURIComponent escape eval globalThis isFinite isNaN parseFloat parseInt undefined unescape
Buffer URL URLSearchParams __dirname __filename clearImmediate clearInterval clearTimeout console exports global module process
queueMicrotask setImmediate setInterval setTimeout structuredClone performance fetch Headers Request Response FormData Blob File
AbortController AbortSignal TextDecoder TextEncoder WebSocket crypto
window document navigator location history localStorage sessionStorage self parent top frames alert confirm prompt atob btoa
addEventListener removeEventListener dispatchEvent postMessage getComputedStyle matchMedia requestAnimationFrame caches clients
cancelAnimationFrame Audio Event CustomEvent Image Node NodeList Element HTMLElement XMLHttpRequest FileReader Worker DOMParser
MutationObserver IntersectionObserver ResizeObserver Notification indexedDB screen customElements importScripts registerPlugin
$ jQuery _ angular Vue React ReactDOM Backbone Ember moment dayjs axios io d3 L google firebase bootstrap Stripe paypal grecaptcha
hcaptcha gapi FB Chart Swal toastr Handlebars Mustache marked DOMPurify CKEDITOR tinymce ace monaco chrome browser wp gtag ga
define describe it test expect beforeEach afterEach beforeAll afterAll before after context jest vi xit xdescribe fit fdescribe cy Cypress jasmine sinon chai
assert browser element by protractor db rs sh print artifacts contract web3 ethers hre task pm http NodeJS Express JSX
""".split()) - {"db"}


_BUNDLE = re.compile(r"__webpack_require__|webpackBootstrap|webpackChunk|parcelRequire|MODULE_NOT_FOUND|"
                     r"\bfunction\s*\w*\(\w,\w,\w\)\{function \w\(\w,\w\)\{if\(!\w\[\w\]\)")
_FOR_CONTENT = re.compile(
    r"e_?tag|check_?sum|md5_?sum|gravatar|avatar|cache_?(?:key|name|bust\w*)|finger_?print|file_?hash|content_?hash|integrity|"
    r"(?:file|image|img|css|html|svg|asset|template|bundle)_?(?:data|buffer|content|contents|source|src|name|path)?\b", re.I)
_FOR_SAFETY = re.compile(r"pass(?!ed|es|ing|_?through)|secret|token|salt|credential|auth(?!or(?!i))|(?<!as)(?<!de)sign(?!al|if)|session|otp|\bpin\b|"
                         r"verif|csrf|xsrf|nonce|api_?key|private|coupon|voucher|licen[cs]e", re.I)
_FUNCTION_HEAD = re.compile(
    r"(?:\)\s*(?::[^;{}()=]+)?(?:=>)?|=>)\s*$")
_BLOCK_HEAD = re.compile(r"(?<![\w$.])(?:if|for|while|switch|catch|with)\s*$")


class CodeContext:
    """Looks at one project. Files are read when first needed, and once."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._masked: Dict[Path, tuple] = {}
        self._index: Optional[tuple] = None
        self._folders: Dict[Path, bool] = {}
        self._html: Optional[HtmlValues] = None

    # ---- samples --------------------------------------------------------

    def sample_reason(self, rel: str) -> Optional[str]:
        """
        Why the file cannot be part of the program, None if it can.

        A module has to define or import what it uses. A file that does neither, that
        nothing in the project names, and whose missing names no plain script defines,
        fails on its first line. A folder made of such files holds samples.
        """
        path = self.root / rel
        if path.suffix.lower() not in _CODE or self._read(path) is None or self._named_elsewhere(path):
            return None
        missing = self._missing(path)
        if missing:
            return f"code sample: nothing loads this file, and it never defines {', '.join(missing[:3])}"
        if self._folder_of_samples(path.parent):
            return "code sample: nothing loads this file, and the files next to it cannot run"
        return None

    def _named_elsewhere(self, path: Path) -> bool:
        # Any mention counts, in a comment or a list of files too.
        return bool(self._project()[0].get(path.stem, set()) - {path})

    def _missing(self, path: Path) -> List[str]:
        """Names the file uses and never defines; none if it could get them in a way not seen here."""
        read = self._read(path)
        if read is None or _LOADS.search(read[1]):
            return []
        code = read[0]
        if _IN_BROWSER.search(code):
            return []
        found = []
        for name in dict.fromkeys(m.group(1) for m in _USED.finditer(code)):
            if name in _GLOBALS or name in _KEYWORDS or name in self._project()[1]:
                continue
            # Defined if it stands anywhere else than before a "." or a call. A method
            # "name (...) {" is a definition as well.
            uses = 0
            for m in re.finditer(_NAME.format(re.escape(name)), code):
                after = re.match(r"\s*(\??\.(?![.\d])|\()", code[m.end():m.end() + 40])
                if after is None or re.search(r"\b(?:function|class)\s*\*?\s*$", code[max(0, m.start() - 20):m.start()]):
                    break
                if after.group(1) == "(":
                    end = close(code, m.end() + after.end() - 1)
                    if re.match(r"\)\s*(?::[^;{}()=]+)?\{", code[end:end + 120]):
                        break
                uses += 1
            else:
                if uses:
                    found.append(name)
        return found

    def _folder_of_samples(self, folder: Path) -> bool:
        if folder not in self._folders:
            files = [p for p in folder.iterdir() if p.suffix.lower() in _CODE and p.is_file()]
            samples = sum(1 for p in files if not self._named_elsewhere(p) and self._missing(p))
            # A folder of a program has none, so a quarter is plenty.
            self._folders[folder] = samples >= 3 and samples * 4 >= len(files)
        return self._folders[folder]

    def _project(self) -> tuple:
        """(word -> files that contain it, names that plain scripts and ``global.x =`` define for others)."""
        if self._index is None:
            words: Dict[str, Set[Path]] = {}
            shared: Set[str] = set()
            for path in self._files():
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                for word in set(re.findall(r"[\w$-]+(?:\.[\w$-]+)*", text)):
                    # "shop.controller" and "shop.controller.js" both name shop.controller.js
                    for form in {word, word.rsplit(".", 1)[0]}:
                        words.setdefault(form, set()).add(path)
                if path.suffix.lower() in _CODE:
                    shared |= set(re.findall(r"\b(?:global|globalThis|window|self)\.([\w$]+)\s*=(?!=)", text))
                    if not _LOADS.search(text) and not re.search(r"^\s*export\b|\bmodule\.exports\b", text, re.MULTILINE):
                        shared |= set(re.findall(r"^(?:var|let|const|function|class)\s+([\w$]+)", text, re.MULTILINE))
                shared |= set(re.findall(r"\bdeclare\s+(?:global|var|let|const|function|class|namespace)\s+([\w$]+)", text))
            self._index = (words, shared)
        return self._index

    def _files(self) -> List[Path]:
        out, folders = [], [self.root]
        while folders:
            try:
                entries = list(folders.pop().iterdir())
            except OSError:
                continue
            for p in entries:
                if p.is_symlink():
                    continue
                if p.is_dir():
                    if p.name not in _SKIP_DIRS:
                        folders.append(p)
                elif (p.suffix.lower() in _NAMES_FILES or _SETTINGS.match(p.name)) and p.stat().st_size <= _MAX_BYTES:
                    out.append(p)
        return out

    def _read(self, path: Path) -> Optional[tuple]:
        if path not in self._masked:
            try:
                self._masked[path] = mask(path.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                self._masked[path] = None
        return self._masked[path]

    # ---- packages -----------------------------------------------------------

    def major_version(self, rel: str, package: str) -> Optional[int]:
        """The lowest major version that package.json allows for a file, None if it does not say."""
        for folder in (self.root / rel).parents:
            try:
                manifest = json.loads((folder / "package.json").read_text(encoding="utf-8", errors="replace"))
                wanted = {**manifest.get("devDependencies", {}), **manifest.get("dependencies", {})}.get(package)
            except (OSError, ValueError, AttributeError, TypeError):
                wanted = None
            if wanted:
                version = re.match(r"(?:\^|~|=|v|>=)?\s*(\d+)(?:\.[\dx*]+)*(?:-[\w.]+)?$", str(wanted).strip())
                return int(version.group(1)) if version else None
            if folder == self.root:
                break
        return None

    # ---- HTML ---------------------------------------------------------------

    def html_fixed(self, rel: str, line: int) -> bool:
        if self._html is None:
            self._html = HtmlValues(self.root)
        return self._html.fixed(rel, line)

    # ---- checks before a use ----------------------------------------------

    def slash_refused(self, rel: str, line: int) -> bool:
        """
        The only variable in the path on this line was refused when it contained "/":
        ``if (!name.includes('/')) { sendFile(resolve('files', name)) }``.
        """
        read = self._read(self.root / rel)
        if read is None:
            return False
        code, text = read
        starts = [0, *(m.end() for m in re.finditer("\n", code))]
        if not 0 < line <= len(starts):
            return False
        at = starts[line - 1]
        used = code[at:code.find("\n", at) if "\n" in code[at:] else len(code)]
        names = set(re.findall(r"(?<![\w$.])[a-z_$][\w$]*", used)) - {
            "res", "response", "reply", "path", "fs", "return", "await", "resolve", "join", "__dirname", "process"}
        if len(names) != 1:
            return False
        name = re.escape(names.pop())
        for m in re.finditer(rf"\bif\s*\(\s*!\s*{name}\.includes\(\s*(['\"])/\1\s*\)\s*\)\s*\{{", text[:at]):
            if close(code, m.end() - 1) > at:
                return not re.search(rf"(?<![\w$.]){name}\s*=(?!=)", code[m.end():at])
        return False

    # ---- files a tool wrote ------------------------------------------------

    def generated(self, rel: str) -> bool:
        """Written by a bundler. The mistake, if any, is in a source file or a package."""
        try:
            with open(self.root / rel, encoding="utf-8", errors="replace") as fh:
                return bool(_BUNDLE.search(fh.read(5000)))
        except OSError:
            return False

    # ---- the function around a line ---------------------------------------

    def _function(self, rel: str, line: int) -> Optional[tuple]:
        """(code, text, start, end, start of the line) of the innermost function around ``line``."""
        read = self._read(self.root / rel)
        if read is None:
            return None
        code, text = read
        starts = [0, *(m.end() for m in re.finditer("\n", code))]
        if not 0 < line <= len(starts):
            return None
        at = starts[line - 1]
        at += len(code[at:]) - len(code[at:].lstrip())
        depth = 0
        for m in reversed(list(re.finditer(r"[{}]", code[:at]))):
            depth += 1 if m.group() == "}" else -1
            if depth >= 0:
                continue
            depth = 0
            head = _FUNCTION_HEAD.search(code[max(0, m.start() - 300):m.start()])
            if head is None:
                continue
            begin = m.start()
            closing = code.rfind(")", 0, m.start())
            if "=>" not in head.group() or head.group().lstrip().startswith(")"):
                begin = _opening(code, closing)
                if _BLOCK_HEAD.search(code[max(0, begin - 20):begin]):
                    continue
            # Its name stands before the parameters.
            begin = code.rfind("\n", 0, begin) + 1
            return code, text, begin, close(code, m.start()) + 1, at
        return None

    def hash_use(self, rel: str, line: int) -> bool:
        """
        The hash is an ETag, a file name or the address of a picture. The names around it
        must say so, and none may hint at a password, a token or a signature.
        """
        found = self._function(rel, line)
        if found is None:
            return False
        code, text, start, end, at = found
        if end - start > 6000:
            return False
        # What is hashed and what becomes of it: the statement and the lines next to it.
        near = text[max(start, text.rfind("\n", 0, max(0, text.rfind("\n", 0, at) - 1))):end]
        near = "\n".join(near.split("\n")[:8])
        return bool(_FOR_CONTENT.search(near)) and not _FOR_SAFETY.search(text[start:end])

    def decides_nothing(self, rel: str, line: int) -> bool:
        """
        ``(req, res, next) => { track(() => req.body.role === 'admin'); next() }``: only calls
        in a row, then ``next()``. Whatever the comparison says, the request goes on.
        """
        found = self._function(rel, line)
        for _ in range(3):  # the comparison often sits in a callback of its own
            if found is None:
                return False
            code, _text, start, end, at = found
            body_at = code.find("{", self._parameters_end(code, start))
            body = code[body_at + 1:end - 1]
            if re.search(r"(?<![\w$.])next\s*\(\s*\)\s*;?\s*$", body):
                # A call can still refuse by itself: requireThat(() => ...)
                names = re.findall(r"(?<![\w$.])((?:[\w$]+\.)*[\w$]+)\s*\(", body)
                flat = re.sub(r"\{[^{}]*\}", "", body)
                return (not re.search(r"(?<![\w$.])(?:if|switch|throw|return|await)\b|\bres\b|\?(?![.?])", flat)
                        and not re.search(r"\bthrow\b|\bres\s*\.", body)
                        and not any(re.search(r"assert|require|ensure|check|verify|must|guard|allow|deny|refuse|authori", n, re.I)
                                    for n in names))
            line = code.count("\n", 0, start) + 1
            outer = self._function(rel, line)
            if outer is None or outer[2] == start:
                return False
            found = outer
        return False

    @staticmethod
    def _parameters_end(code: str, start: int) -> int:
        opening = code.find("(", start)
        return close(code, opening) if opening >= 0 else start

    def only_times_read(self, rel: str, line: int) -> bool:
        """``const t = jwt.decode(x)``, of which only ``t.exp``, ``t.iat`` or ``t.nbf`` is used."""
        found = self._function(rel, line)
        if found is None:
            return False
        code, _text, _start, end, at = found
        m = re.match(r"\s*(?:const|let|var)\s+([\w$]+)\s*(?::[^=\n]+)?=[^;\n]*\bdecode\s*\(", code[at:])
        if m is None:
            return False
        name = re.escape(m.group(1))
        rest = code[at + m.end():end]
        uses = [rest[u.end():u.end() + 12] for u in re.finditer(rf"(?<![\w$.]){name}(?![\w$])", rest)]
        times = [u for u in uses if re.match(r"\s*(?:\?|!)?\.(?:iat|exp|nbf)\b", u)]
        # The others only ask whether there is a token: t ? ... , if (!t), t && ...
        return bool(times) and all(u in times or re.match(r"\s*(?:\?(?!\.)|&&|\)|\|\|)", u) for u in uses)

    def made_here(self, rel: str, line: int) -> bool:
        """``eval(sum)`` where every piece of ``sum`` is a number or a text the program picked."""
        found = self._function(rel, line)
        if found is None:
            return False
        code, text, start, _end, at = found
        m = re.search(r"\beval\s*\(\s*([\w$]+)\s*\)", code[at:].split("\n", 1)[0])
        return bool(m) and self._own(code, text, start, at, m.group(1), 6)

    def _own(self, code: str, text: str, start: int, at: int, name: str, depth: int) -> bool:
        defined = list(re.finditer(rf"(?<![\w$.])const\s+{re.escape(name)}\s*(?::[^=\n]+)?=(?!=)\s*([^;\n]+)", code[start:at]))
        if len(defined) != 1 or not depth:
            return False
        value = defined[0].group(1)
        # Known functions of numbers and texts; every other name must be made here as well.
        value = re.sub(r"\.\s*(?:toString|join|toFixed|length|trim)\b", "", re.sub(r"\bMath\s*\.\s*\w+", "", value))
        if re.search(r"\.\s*[A-Za-z_$]", value) or "`" in value and "${" in text[start + defined[0].start():start + defined[0].end()]:
            return False
        return all(self._own(code, text, start, at, n, depth - 1)
                   for n in set(re.findall(r"(?<![\w$])[A-Za-z_$][\w$]*", re.sub(r"'[^']*'|\"[^\"]*\"", "", value))) - {"String", "Number"})


def _opening(code: str, at: int) -> int:
    """Index of the bracket that the one at ``at`` closes."""
    depth = 0
    for i in range(at, -1, -1):
        if code[i] in ")]}":
            depth += 1
        elif code[i] in "([{":
            depth -= 1
            if depth == 0:
                return i
    return 0
