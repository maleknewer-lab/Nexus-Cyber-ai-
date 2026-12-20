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
| `run_benchmark.py` | Runs the framework and scores it against the ground truth. |
| `scoring.py` | Pure scoring logic (unit-tested). |

## How scoring works

Juice Shop implements the full OWASP Top 10. We score at **OWASP-category
granularity**: for each expected category that the *active modules can detect*,
did the framework surface at least one non-suppressed finding?

- **Detection rate (recall)** = detected ÷ detectable-by-active-modules.
- **Suppressed (FP)** = findings the analysis layer marked `false_positive`.
- **Unexpected open** = open findings outside the expected set (review these).

SAST-only runs are scored only against SAST-detectable categories, so the number
is fair before the DAST phase exists.

## Running it

### SAST only (no container needed)

```bash
# 1. Get the source
./benchmark/fetch_target_source.sh

# 2. Scan + score. With semgrep.dev access, omit --sast-config to use the full
#    registry packs; otherwise use the bundled offline ruleset:
python benchmark/run_benchmark.py --sast-only \
    --sast-config benchmark/rules/nodejs-basic.yml \
    --report benchmark/report.json
```

### Full run (recon + SAST — needs the running container)

```bash
docker compose -f benchmark/docker-compose.yml up -d     # target at 127.0.0.1:3000
python benchmark/run_benchmark.py --report benchmark/report.json
docker compose -f benchmark/docker-compose.yml down
```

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

This file is the yardstick — update the baseline block as each phase lands.
