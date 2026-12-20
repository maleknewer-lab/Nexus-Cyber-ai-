# Nexus Cyber-AI — Assisted Pentest Framework

A Python framework that orchestrates mature security tooling and adds an
analysis layer to scan **self-owned** applications, verify findings, and
(in later phases) produce controlled proof-of-concept exploits — strictly
within the legal/ethical boundaries defined in [`docs/DESIGN.md`](docs/DESIGN.md).

> ⚠️ **Only point this at assets you own and are authorized to test.** Nothing
> runs unless a target is explicitly listed in `scope.yaml` and the file is
> marked `authorized: true`. Scope is enforced **in code** (fail-closed), not
> just by convention.

## Status — Phase 1 (skeleton)

This is the phase-1 foundation from the roadmap:

- **Orchestrator + CLI** — reads `scope.yaml`, runs modules in order, and
  refuses any target not explicitly in scope.
- **Scope enforcement** (`core/scope.py`) — supports `web` / `mobile` / `network`
  target types; hostnames, base URLs and CIDR ranges.
- **Unified Finding schema** (`core/finding.py`) — every module emits the same
  JSON structure (id, severity, OWASP category, target, evidence, status).
- **Recon module** (`modules/recon.py`) — HTTP tech fingerprint + missing
  security headers (web) and nmap port scan (network). Uses `requests` and
  `python-nmap` only — **no scapy, no root**.
- **Minimal reporter** — JSON report + console summary.

Later phases add SAST (semgrep), DAST (ZAP + nuclei), the Analysis layer,
the Reporter, and the Knowledge Base — they slot into the existing module
pipeline without restructuring.

## Layout

```
core/            # finding schema, scope enforcement, module base, orchestrator
modules/         # recon.py (sast/dast/analysis land here in later phases)
reporting/       # phase-1 JSON + console reporter
scope/           # scope.example.yaml  (copy to scope.yaml and edit)
knowledge_base/  # reserved for phase 4
docs/            # DESIGN.md
tests/           # unit tests — no live targets are contacted
```

## Install

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
# Network recon also needs the nmap binary: e.g. `apt install nmap`.
```

## Usage

1. Copy the example scope and edit it for assets **you own**:

   ```bash
   cp scope/scope.example.yaml scope/scope.yaml
   # add your targets, then set `authorized: true`
   ```

2. List what is in scope (no scanning):

   ```bash
   python nexus_cli.py --scope scope/scope.yaml --list
   ```

3. Run recon and write a JSON report:

   ```bash
   python nexus_cli.py --scope scope/scope.yaml --report out/findings.json -v
   ```

   Scan a single target: `--target xpark-staging`.

## Testing

```bash
pip install pytest
pytest -q
```

The test suite contacts **no** live targets: network calls are mocked and the
scope gate is verified to fail closed.

## Safety / Rules of Engagement

- Run exploitation only against a local (Docker) or staging copy — never shared
  production hosting.
- Use dummy data only; no real PII during testing.
- PoCs document a vulnerability and then help fix it — no weaponized payloads.
- Review the hosting provider's AUP before scanning anything hosted there.

See [`docs/DESIGN.md`](docs/DESIGN.md) for the full design and capability tiers.
