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
| `reviewed_findings.yaml` | A verdict for every static finding: right or false alarm. |
| `known_weaknesses.yaml` | Weaknesses with their exact place, to count which ones are found. |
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
- **Recall per weakness** = weaknesses in `known_weaknesses.yaml` that a finding points at,
  at the right place and for the right reason (CWE). `tagged` is the complete list of
  places the authors of Juice Shop marked in the code, `other` was collected by reading
  the code behind further challenges.
- **Right, but gone** = findings judged right in `reviewed_findings.yaml` that this run no
  longer reports. It appears only when there are some: fewer false alarms must not cost these.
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

## Per-finding baseline (static: SAST + AUTHZ + FINANCE)

Bundled rules only (no semgrep.dev), before and after the change that added
`known_weaknesses.yaml`:

| | before | after |
|---|---|---|
| Precision | 47% (36/76) | 84% (68/81) |
| Right findings lost | | 0 |
| Recall, tagged | 16% (5/31) | 74% (23/31) |
| Recall, other | 24% (9/38) | 58% (22/38) |

Eight of the 31 tagged weaknesses are out of reach for a scan of Node.js source: three are
in smart contracts, five are hidden pages or an outdated list entry.

**These numbers flatter the scanner.** The rules were written while looking at this source,
so expect less on other code. As a check on code the rules were not written for, open
findings of the same scan on published packages:

| | before | after |
|---|---|---|
| ghost 5.59.0, `core/server` | 117 | 34 |
| nodebb 1.4.0, `src` | 20 | 13 |
| express-gateway 1.16.11 | 30 | 30 |

Most of the drop comes from login checks kept as a list in another file. These findings have
no verdicts, so they show less noise, not a precision. A few fixes were made after looking
at the first results there.

What was wrong with the 40 false alarms, and what became of them:

| Kind | Before | Left |
|---|---|---|
| Code samples that never run | 12 | 0 |
| Routes of the challenge game, without user data | 11 | 7 |
| Data that is fixed or checked before its use (YAML files, file names, tokens) | 7 | 1 |
| Amounts that are only displayed | 4 | 0 |
| Public on purpose | 2 | 1 |
| Harmless use of weak functions (build checksum, closing a route) | 2 | 0 |
| Code that only watches for solved challenges | 2 | 1 |

Three new ones came with the new rules. Still missed: mostly business logic (negative
quantities, unpaid membership, reused captcha), CSRF and data shown to the wrong user.

## Business logic and CSRF (static: SAST + AUTHZ + FINANCE)

Bundled rules only. The list of known weaknesses is the same as before.

| | before | after |
|---|---|---|
| Precision | 84% (68/81) | 89% (85/95) |
| Right findings lost | | 0 |
| Recall, tagged | 74% (23/31) | 74% (23/31), all the source can show |
| Recall, other | 58% (22/38) | 84% (32/38) |

New: requests another site can forge (CSRF), negative quantities, payments skipped with an
unknown payment method, logins without a limit, codes that work more than once, coupons
that are encoded and not signed, stock and lists lost to simultaneous requests, whole user
records in answers, JSONP, names changed after their check, uploads of any type.

Seven of the ten false alarms left are routes of the challenge game. Still missed: a type
check that is missing after the upload, text put into a template and into a page, a
duplicate key in the request body, a user id taken from the body by a generated API, and
two users whose masked e-mail addresses are the same.

**The new rules were written while looking at this source too.** Open findings on packages
they were not written for (no verdicts, so this shows noise, not precision). Some of the
fixes were made after looking at the first results there:

| | before | after |
|---|---|---|
| ghost 5.59.0, `core/server` | 34 | 33 |
| nodebb 1.4.0, `src` | 13 | 10 |
| express-gateway 1.16.11 | 30 | 30 |
| keystone 4.2.1 | 17 | 6 |
| uptime-kuma 2.0.0-dev.0, `server` | 4 | 4 |
| parse-server 6.2.0, `lib` | 3 | 1 |

The new checks reported one thing in these six: an upload without a type filter (low).

This file is the yardstick — update the baseline block as each phase lands.
