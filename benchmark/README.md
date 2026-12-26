# Nexus Benchmark — OWASP Juice Shop

A local, isolated reference target with **known** vulnerabilities, plus a harness
that runs the framework against it and measures detection rate and false
positives. Re-run this after every phase to track whether the framework is
getting better.

> Everything here is **local and isolated**. The target is a deliberately
> vulnerable training app bound to `127.0.0.1` — never a live/production system.

## What's here

| File | Purpose |
|------|---------|
| `docker-compose.yml` | Runs OWASP Juice Shop (Node.js) on `127.0.0.1:3000`. |
| `fetch_target_source.sh` | Clones the Juice Shop **source** (for SAST) into `target-src/`. |
| `scope.benchmark.yaml` | Scope entry for the local target (`authorized: true`). |
| `ground_truth.yaml` | Known OWASP categories in Juice Shop + which module type can detect each. |
| `rules/nodejs-basic.yml` | Small **offline** Node.js semgrep ruleset (for environments without `semgrep.dev`). |
| `run_benchmark.py` | Runs the framework (`--modules recon,sast,sca,dast`) and scores it against the ground truth. |
| `scoring.py` | Pure scoring logic (unit-tested). |

## How scoring works

Juice Shop implements the full OWASP Top 10. We score at **OWASP-category
granularity**: for each expected category that the *active modules can detect*,
did the framework surface at least one non-suppressed finding?

- **Detection rate (recall)** = detected ÷ detectable-by-active-modules. It counts
  categories: one right finding is enough for a category.
- **Precision** = right findings ÷ reviewed findings, from the verdicts in
  `reviewed_findings.yaml` (static modules). New findings show up as "not reviewed"
  until somebody reads the code and adds a verdict.
- **Suppressed (FP)** = findings the analysis layer marked `false_positive`.
- **Unexpected open** = open findings outside the expected set (review these).

Partial runs are scored only against the categories their active modules can
detect (`detectable_by` in `ground_truth.yaml`), so a static-only run in an
offline environment still gives a fair number. The report also shows **which
module** surfaced each detected category and open findings per module, so each
phase's contribution is visible.

Module types: `recon`, `sast` (semgrep), `sca` (npm audit / osv-scanner), `dast`
(OWASP ZAP + nuclei). Since Phase 3, **A06 is scored against `sca`/`dast`, not
`sast`** — so a SAST-only run had 4 detectable categories instead of 5 until Phase 5 added rules for more.

## Running it

### SAST only (no container needed)

```bash
# 1. Get the source
./benchmark/fetch_target_source.sh

# 2. Scan + score. Uses the bundled rules, plus the registry packs if semgrep.dev
#    can be reached. --sast-config benchmark/rules/nodejs-basic.yml repeats the
#    old baselines below.
python benchmark/run_benchmark.py --sast-only --report benchmark/report.json
```

### Static (SAST + SCA — no container needed)

SCA needs `npm` (and/or `osv-scanner`) plus access to the npm registry /
api.osv.dev. Juice Shop ships without a lockfile; the SCA module generates one in
a temp directory (`--ignore-scripts`), never in `target-src/`.

```bash
python benchmark/run_benchmark.py --modules sast,sca \
    --sast-config benchmark/rules/nodejs-basic.yml --report benchmark/report.json
```

### Full run (recon + SAST + SCA + DAST — needs the running container)

DAST needs **nuclei** on `PATH` and **OWASP ZAP**: either its packaged scan
scripts on `PATH`, or Docker (ZAP then runs from `ghcr.io/zaproxy/zaproxy:stable`
with `--network host` on Linux; Docker Desktop for Mac/Windows reaches
`127.0.0.1:3000` through `host.docker.internal`).

```bash
docker compose -f benchmark/docker-compose.yml up -d     # target at 127.0.0.1:3000
python benchmark/run_benchmark.py --dast-active --report benchmark/report.json
docker compose -f benchmark/docker-compose.yml down
```

`--dast-active` runs ZAP's **active** scan (attack payloads). It only takes
effect because `scope.benchmark.yaml` sets `allow_active_scan: true` for this
local training target; without the flag, ZAP runs the passive baseline. ZAP
active scans of Juice Shop take a while (tens of minutes).

## First baseline (Phase 2, SAST-only)

Measured against the Juice Shop `v17.1.1` backend source with the offline
ruleset (`rules/nodejs-basic.yml`), scanning `routes/ lib/ models/ data/ app.ts`:

```
Active modules      : sast
Detection rate      : 60%  (3/5 SAST-detectable categories)
Open findings       : 26
Suppressed (FP)     : 0

Detected : A02 Cryptographic Failures, A03 Injection,
           A08 Software & Data Integrity Failures
Missed   : A06 Vulnerable/Outdated Components, A10 SSRF
```

**Reading the baseline:** with the full semgrep registry packs (available in an
environment with `semgrep.dev` access) the detected set grows. The two misses
are expected gaps that later phases close:

- **A06 Vulnerable Components** needs dependency/SCA scanning (planned: `nuclei`
  templates / `trivy` / `npm audit` integration).
- **A10 SSRF** and the DAST-only categories (A01, A04, A05, A07) need the
  **DAST phase** (ZAP + nuclei) against the running container.

## Phase 3 baseline (static: SAST + SCA)

Measured in the cloud container (no Docker, so no DAST) against the Juice Shop
`v17.1.1` source, whole checkout, offline semgrep ruleset, npm audit only
(osv-scanner not installed):

```
Active modules      : sast, sca
Detection rate      : 80%  (4/5 detectable by sast+sca)
Open findings       : 270  (sast 28, sca 242)
Suppressed (FP)     : 0

Detected : A02 [sast], A03 [sast], A06 [sca], A08 [sast]
Missed   : A10 SSRF  (needs DAST, or registry semgrep rules)
```

SCA found 241 advisories across 70 npm packages in `package.json` and
`frontend/package.json` (47 critical, 102 high). The DAST-only categories (A01,
A04, A05 beyond recon, A07, A10) still need the **full run** on a machine with
Docker; that is the next number to record here.

## Phase 5 baseline (static: SAST + AUTHZ)

Same source and environment, now with the bundled rules (`rules/nodejs`, no
registry packs) and the authz module:

```
Active modules      : sast, authz
Detection rate      : 100%  (7/7 detectable by sast+authz)
Open findings       : 59  (sast 41, authz 18)
Suppressed (FP)     : 4

Detected : A01 [authz, sast], A02, A03, A05, A07, A08, A10 [sast]
```

A01, A05 and A07 are now also scored against static modules, so the rate is not
comparable with the earlier ones. The rules were adjusted while looking at this
source, so expect a lower rate on other code. Manual tests (info) do not count as
detected.

This file is the yardstick — update the baseline block as each phase lands.
