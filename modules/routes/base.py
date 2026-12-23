"""
What every route reader produces, whatever the language of the application.

A reader knows one framework. It gets the project folder and returns the entry
points it finds as :class:`Route` objects; judging them and writing the tests is
the job of :mod:`modules.authz`. See ``docs/DESIGN.md`` for how to add one.
"""

from __future__ import annotations

import abc
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional, Set


@dataclass(frozen=True)
class Call:
    """A handler or middleware as written, plus the code behind the name if found."""

    text: str
    body: str = ""
    #: Set by a reader that knows; None leaves it to the patterns in modules.authz,
    #: which are made for Express.
    checks_login: Optional[bool] = None
    checks_role: Optional[bool] = None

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


@dataclass(frozen=True)
class Snippet:
    """A function of the project, comments blanked."""

    file: str
    line: int
    text: str


@dataclass
class Route:
    """One entry point: an HTTP route, or a function clients can call directly."""

    method: str  # GET, POST, ..., ALL, or ACTION for a server action
    path: str    # parameters as ":name"; for an action its name
    file: str    # relative to the project, with forward slashes
    line: int
    middleware: List[Call]  # what runs before the handler, in order
    handler: Call
    mounted: bool = True    # False: the full path is not known
    framework: str = "Express"
    #: A check that may or may not apply to this route, for the tester to look at.
    unsure: Optional[str] = None
    #: What the handler does with its input. None: derived in modules.authz.
    facts: Optional["Facts"] = None
    #: The handler and, after it, the project functions it calls, also in other files.
    #: Read on demand, since only modules.finance looks that far.
    trace: Callable[[], List[Snippet]] = field(default=list, repr=False, compare=False)

    @property
    def name(self) -> str:
        return f"{self.method} {self.path}"


@dataclass
class Facts:
    ids: List[str]             # inputs that select a record
    fields: Set[str]           # inputs by name
    uses_identity: bool        # the current user takes part beyond the login check
    saves_whole_input: bool    # unknown fields reach the database


@dataclass
class RouteMap:
    routes: List[Route] = field(default_factory=list)
    #: Parts the reader recognised but cannot look into.
    gaps: List[str] = field(default_factory=list)


class RouteReader(abc.ABC):
    framework: str

    @abc.abstractmethod
    def read(self, root: Path) -> RouteMap:
        """The routes of this framework below ``root``; empty if it is not used."""
