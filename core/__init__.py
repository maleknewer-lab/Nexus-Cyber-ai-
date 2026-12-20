"""
Nexus Cyber-AI — Core package.

Contains the framework-level building blocks that are independent of any
single scanning technique:

- :mod:`core.finding`       Unified result schema (``Finding``) emitted by every module.
- :mod:`core.scope`         Authorization boundary (``Scope``) — enforced in code, not just docs.
- :mod:`core.module_base`   Base class every scanning module implements.
- :mod:`core.orchestrator`  Workflow coordinator that runs modules in order, scope-gated.
"""

__version__ = "0.1.0"
