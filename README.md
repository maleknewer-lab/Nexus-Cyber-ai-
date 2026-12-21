# Nexus Cyber-AI — Assisted Pentest Framework

A Python framework that orchestrates mature security tooling and adds an
analysis layer to scan **self-owned** applications, verify findings, and
(in later phases) produce controlled proof-of-concept exploits — strictly
within the legal/ethical boundaries defined in [`docs/DESIGN.md`](docs/DESIGN.md).

> ⚠️ **Only point this at assets you own and are authorized to test.** Nothing
> runs unless a target is explicitly listed in `scope.yaml` and the file is
> marked `authorized: true`. Scope is enforced **in code** (fail-closed), not
> just by convention.

## Status — Phases 1–3

Foundation, static analysis, dependency scanning and DAST from the roadmap:

- **Orchestrator + CLI** — reads `scope.yaml`, runs modules in order, and
  refuses any target not explicitly in scope.
- **Scope enforcement** (`core/scope.py`) — supports `web` / `mobile` / `network`
  target types; hostnames, base URLs, CIDR ranges, and a per-target `code_path`
  for static analysis.
- **Unified Finding schema** (`core/finding.py`) — every module emits the same
  JSON structure (id, severity, OWASP category, target, evidence, status).
- **Recon module** (`modules/recon.py`) — HTTP tech fingerprint + missing
  security headers (web) and nmap port scan (network). Uses `requests` and
  `python-nmap` only — **no scapy, no root**.
- **SAST module** (`modules/sast.py`) — runs **semgrep** over the target's
  `code_path` and maps results onto the Finding schema. Default rule packs are
  tuned for Node.js (`p/javascript`, `p/typescript`, `p/nodejs`, `p/owasp-top-ten`).
- **Analysis layer** (`modules/analysis.py`) — de-duplicates findings, suppresses
  known false positives (vendored/generated/test paths, user-listed rule ids) by
  marking them `false_positive`, and assigns a rough CVSS score. Conservative:
  never raises severity, never deletes a finding.
- **SCA module** (`modules/sca.py`) — dependency scanning for OWASP **A06**:
  `npm audit` per `package.json` (run on a temp copy; a lockfile is generated
  there with `--ignore-scripts` if the project has none) and `osv-scanner`.
  Advisories reported by both tools are merged.
- **DAST module** (`modules/dast.py`) — **OWASP ZAP** packaged scans (local
  scripts or the official Docker image) and **nuclei** against the target's
  authorized `urls`. Every base URL is re-authorized before a scan and any
  result on an out-of-scope URL is dropped. **Passive by default**: ZAP's
  active scan runs only with `--dast-active` *and* `allow_active_scan: true` on
  the target. nuclei runs with interactsh disabled and `dos` templates excluded.
- **CWE → OWASP mapping** (`core/owasp_map.py`) shared by DAST/SCA.
- **Minimal reporter** — JSON report + console summary.
- **Benchmark** (`benchmark/`) — OWASP Juice Shop + ground truth + scoring.

Later phases add a richer Reporter and the Knowledge Base — they slot into the
existing pipeline without restructuring.

## Layout

```
core/            # finding schema, scope enforcement, module base, orchestrator
modules/         # recon.py, sast.py, sca.py, dast.py, analysis.py
reporting/       # JSON + console reporter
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
# SAST needs semgrep (installed via requirements.txt; `semgrep --version` to verify).
# SCA needs npm (Node.js) and/or osv-scanner. DAST needs nuclei and OWASP ZAP
# (or Docker, to run ZAP from ghcr.io/zaproxy/zaproxy:stable). Missing tools are
# reported as info findings, not crashes.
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

3. Run the pipeline (recon → SAST → SCA → DAST) and write a JSON report:

   ```bash
   python nexus_cli.py --scope scope/scope.yaml --report out/findings.json -v
   ```

   - Scan a single target: `--target xpark-staging`.
   - Static only (no traffic to the app): `--skip-module recon --skip-module dast`.
   - ZAP active scan (attack payloads) for targets that opt in with
     `allow_active_scan: true`: `--dast-active`.
   - Restrict tools: `--dast-tool nuclei`, `--sca-tool osv-scanner`.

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
