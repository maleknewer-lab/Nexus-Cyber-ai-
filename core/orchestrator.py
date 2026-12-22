"""
Orchestrator — the workflow coordinator.

Responsibilities:

1. Load and validate the scope.
2. For each requested target, run the registered modules **in order**.
3. Refuse, in code, to run any module against a target that is not explicitly
   authorized in the scope (fail-closed).
4. Collect every module's findings into one unified list.

The module order is fixed and extensible: Recon runs first today; SAST, DAST and
Analysis slot into the same list in later phases without changing this file's
logic.
"""

from __future__ import annotations

import logging
from typing import Callable, Dict, List, Optional, Sequence

from core.finding import Finding
from core.module_base import Module
from core.scope import Scope, ScopeError, Target

log = logging.getLogger("nexus.orchestrator")


class Orchestrator:
    """Runs scope-gated modules over authorized targets.

    An optional ``analysis`` post-processor (e.g.
    :class:`modules.analysis.AnalysisLayer`) is applied to each target's
    aggregated findings — de-duplicating, suppressing known false positives and
    classifying — before they are returned.

    An optional ``on_progress(target_name, module_name, state, count)`` callback
    is told when each module changes state: ``running``, ``done`` (with its
    number of findings), ``failed`` or ``skipped``.
    """

    def __init__(
        self,
        scope: Scope,
        modules: Sequence[Module],
        analysis=None,
        on_progress: Optional[Callable[[str, str, str, int], None]] = None,
    ) -> None:
        self.scope = scope
        self.modules = list(modules)
        self.analysis = analysis
        self._progress = on_progress or (lambda target, module, state, count: None)

    def run_target(self, target_name: str) -> List[Finding]:
        """
        Run all applicable modules against one authorized target.

        Raises
        ------
        ScopeError
            If the target is not explicitly authorized in the scope.
        """
        # Hard gate: resolve + authorize before any module touches the target.
        target: Target = self.scope.authorize(target_name)
        log.info("Target %r authorized (type=%s)", target.name, target.type.value)

        findings: List[Finding] = []
        for module in self.modules:
            if not module.supports(target):
                log.info(
                    "Skipping module %r for target %r (type %s not supported)",
                    module.name, target.name, target.type.value,
                )
                self._progress(target.name, module.name, "skipped", 0)
                continue
            log.info("Running module %r against %r", module.name, target.name)
            self._progress(target.name, module.name, "running", 0)
            try:
                module_findings = module.run(target, self.scope)
            except ScopeError:
                # A scope violation inside a module is a safety stop — re-raise.
                self._progress(target.name, module.name, "failed", 0)
                raise
            except Exception as exc:  # noqa: BLE001 - isolate module failures
                log.exception("Module %r failed on %r: %s", module.name, target.name, exc)
                self._progress(target.name, module.name, "failed", 0)
                continue
            log.info("Module %r produced %d finding(s)", module.name, len(module_findings))
            self._progress(target.name, module.name, "done", len(module_findings))
            findings.extend(module_findings)

        if self.analysis is not None:
            before = len(findings)
            findings = self.analysis.analyze(findings)
            log.info("Analysis layer: %d -> %d finding(s) for %r",
                     before, len(findings), target.name)

        return findings

    def run(self, target_names: Optional[Sequence[str]] = None) -> Dict[str, List[Finding]]:
        """
        Run over several targets.

        Parameters
        ----------
        target_names:
            Names to scan. If ``None``, every target declared in the scope is run.

        Returns
        -------
        dict
            Mapping of target name -> list of findings.
        """
        names = list(target_names) if target_names else list(self.scope.targets)
        results: Dict[str, List[Finding]] = {}
        for name in names:
            results[name] = self.run_target(name)
        return results
