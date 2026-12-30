"""
Base class for every scanning module.

A module takes a :class:`~core.scope.Target` (already authorized by the
orchestrator) and the active :class:`~core.scope.Scope`, performs its work, and
returns a list of :class:`~core.finding.Finding`. Keeping this contract tiny is
what lets later phases drop in SAST / DAST / Analysis / Reporter without any
restructuring.

Modules MUST re-check scope (``scope.authorize(...)``) immediately before every
network connection — the orchestrator's up-front check is a gate, not a
substitute for defence in depth.
"""

from __future__ import annotations

import abc
import logging
from typing import Dict, List

from core.finding import Finding
from core.scope import Scope, Target, TargetType


class Module(abc.ABC):
    """Abstract scanning module."""

    #: Short, stable module name — recorded as ``source_module`` on findings.
    name: str = "module"

    #: Target types this module knows how to handle. The orchestrator skips a
    #: module for targets whose type is not listed here.
    supported_types: tuple[TargetType, ...] = ()

    def __init__(self, options: dict | None = None) -> None:
        self.options = options or {}
        #: What each external tool did for the current target, for the report: ``tool``,
        #: ``url``, ``findings`` and any counts. The orchestrator empties it per target.
        self.runs: List[dict] = []
        self.log = logging.getLogger(f"nexus.{self.name}")

    def supports(self, target: Target) -> bool:
        return target.type in self.supported_types

    def coverage(self, target: Target) -> Dict[str, List[str]]:
        """
        The tools a successful run uses, each with what bounds its reach (rule
        packs, URLs, scan mode). Scan history uses it to tell "fixed" from "not
        checked this time". A diagnostic finding tagged ``tool:<name>`` takes
        that tool back out; one without such a tag takes out the whole module.
        """
        return {self.name: []}

    @abc.abstractmethod
    def run(self, target: Target, scope: Scope) -> List[Finding]:
        """Scan ``target`` and return findings. Must honour ``scope`` at every step."""
        raise NotImplementedError
