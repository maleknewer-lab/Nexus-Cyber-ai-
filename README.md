# Nexus Cyber-AI — Assisted Pentest Framework

A Python framework that orchestrates mature security tooling and adds an
analysis layer to scan **self-owned** applications, verify findings, and
(in later phases) produce controlled proof-of-concept exploits — strictly
within the legal/ethical boundaries defined in [`docs/DESIGN.md`](docs/DESIGN.md).

> ⚠️ **Only point this at assets you own and are authorized to test.** Nothing
> runs unless a target is explicitly listed in `scope.yaml` and the file is
> marked `authorized: true`. Scope is enforced **in code** (fail-closed), not
> just by convention.

## Status — Phases 1–5

Foundation, static analysis, dependency scanning, DAST, reporting, the knowledge
base, custom rules and assisted authorization testing from the roadmap:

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
  `code_path` and maps results onto the Finding schema. Runs the bundled rules
  plus registry packs for Node.js (`p/javascript`, `p/typescript`, `p/nodejs`,
  `p/owasp-top-ten`). Without access to semgrep.dev the bundled rules still run and
  the packs are listed as not scanned.
- **Bundled semgrep rules** (`rules/nodejs/`) — SQL/NoSQL/command/code injection,
  path traversal, uploads, hard-coded secrets, CORS, cookies, sessions, JWT, TLS,
  mass assignment, client-controlled roles, SSRF, weak crypto, money handling, XSS,
  redirects, password changes and resets, zip slip, XXE, open folders. Offline only:
  `--semgrep-config nexus-nodejs`.
- **Authorization module** (`modules/authz.py`) — assisted testing of access control
  and business logic, see [below](#authorization-and-business-logic-tests).
- **Finance module** (`modules/finance.py`) — safeguards of code that moves money, see
  [below](#financial-checks).
- **Analysis layer** (`modules/analysis.py`) — de-duplicates findings, suppresses
  known false positives (vendored/generated/test paths, user-listed rule ids) by
  marking them `false_positive`, and assigns a rough CVSS score. Two semgrep rules that
  see one weakness on one line become one finding. `modules/code_context.py` looks at the
  rest of the project: code samples that no program runs do not count, and neither does
  HTML given to React when every piece of it is fixed or strictly checked
  (`modules/html_values.py`). Conservative:
  never deletes a finding, and says why one was suppressed.
  It also points at requests another website can forge (CSRF), negative quantities,
  payments that an unknown payment method skips, and logins without a limit on attempts.
- **SCA module** (`modules/sca.py`) — dependency scanning for OWASP **A06**:
  `npm audit` per `package.json` (run on a temp copy; a lockfile is generated
  there with `--ignore-scripts` if the project has none) and `osv-scanner`.
  Advisories reported by both tools are merged.
  Packages that the lockfile installs for development only are marked and listed
  last; their severity stays as it is.
  The report, the web UI and the console show one entry per package, with the upgrade
  that fixes it and the package that brings it in; every advisory is inside.
- **DAST module** (`modules/dast.py`) — **OWASP ZAP** packaged scans (local
  scripts or the official Docker image) and **nuclei** against the target's
  authorized `urls`. Every base URL is re-authorized before a scan and any
  result on an out-of-scope URL is dropped. **Passive by default**: ZAP's
  active scan runs only with `--dast-active` *and* `allow_active_scan: true` on
  the target. nuclei runs with interactsh disabled and without `dos` templates or those that query
  other services instead of the target (`osint`, `token-spray`, `creds-stuffing`).
- **CWE → OWASP mapping** (`core/owasp_map.py`) shared by DAST/SCA.
- **Local web UI** (`webui/`, `nexus_web.py`) — runs the same pipeline from the
  browser: pick targets and modules, follow progress, browse and export findings.
- **HTML report** (`reporting/html_report.py`) — one self-contained file (Arabic),
  ordered by OWASP category and severity, with evidence, explanation and fix for
  each finding, and what changed since the previous scan. Also JSON + console.
- **Scan history** (`core/history.py`) — every scan is recorded; two scans can be
  compared: new, still present, fixed, not rechecked.
- **False-positive marks** (`core/suppressions.py`) — mark a finding once and it
  stays suppressed in later scans.
- **Knowledge base** (`knowledge_base/entries.yaml`) — explanation, fix and Node.js
  example per vulnerability type, matched by rule, CWE or OWASP category.
- **Benchmark** (`benchmark/`) — OWASP Juice Shop + ground truth + scoring.

## Layout

```
core/            # finding schema, scope, orchestrator, scan history, false-positive marks
modules/         # recon.py, sast.py, authz.py, finance.py, routes/ (one reader per framework), sca.py, dast.py, analysis.py
rules/           # bundled semgrep rules
reporting/       # HTML, JSON and console reports
webui/           # local web UI (FastAPI + one HTML page)
scope/           # scope.example.yaml  (copy to scope.yaml and edit)
knowledge_base/  # vulnerability explanations and fixes (entries.yaml)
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

## Web UI

### Windows

1. Install [Python 3.11+](https://www.python.org/downloads/windows/).
2. Double-click **`start-web.bat`**. The first start creates `.venv` and installs
   the requirements; then the browser opens <http://127.0.0.1:8765>.
3. Copy `scope\scope.example.yaml` to `scope\scope.yaml`, list the targets **you
   own** and set `authorized: true`. In YAML, write Windows paths with forward
   slashes or single quotes: `code_path: C:/projects/xpark`.
4. In the page, load that scope file, choose targets and modules, and start.
   Keep the console window open while scanning; close it to stop the server.

The same from PowerShell, without the batch file:

```powershell
py -3 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe nexus_web.py
```

Optional tools; whatever is missing is listed above the results as not scanned:

| Module | Needs |
|--------|-------|
| SAST   | semgrep (installed with the requirements) |
| SCA    | [Node.js](https://nodejs.org/) for npm audit, [osv-scanner](https://google.github.io/osv-scanner/installation/) |
| DAST   | [nuclei](https://github.com/projectdiscovery/nuclei/releases) in the `tools` folder or on `PATH`; Docker Desktop for ZAP |
| Recon  | [nmap](https://nmap.org/download.html), for `network` targets only |

ZAP runs inside Docker Desktop and reaches an app on `localhost` through
`host.docker.internal`; no Docker setting has to be changed.

To prepare DAST, start Docker Desktop, then in PowerShell in the project folder:

```powershell
mkdir -Force tools
Invoke-WebRequest https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_windows_amd64.zip -OutFile tools\nuclei.zip
Expand-Archive tools\nuclei.zip tools -Force
git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates.git "$HOME\nuclei-templates"
docker pull ghcr.io/zaproxy/zaproxy:stable
```

(`nuclei -update-templates` also gets the templates, but it gives up after 30 seconds
and still ends with exit code 0. To update a clone: `git -C "$HOME\nuclei-templates" pull`.)

The report says how many templates nuclei loaded and how many requests it sent. If it
loaded none, sent none, or most requests failed, that is listed as not checked.

Before a scan with DAST, the page checks Docker, the ZAP image, nuclei with its
templates, and that each target answers. If something is missing, it says what to do
and waits; **ابدأ رغم ذلك** starts the scan without it. The button **تحقق من الجاهزية**
runs the same check alone. A target that stops answering during a scan is not
scanned by the next tool, and the report says so.

### Linux / macOS

`python nexus_web.py` in the environment from *Install*. Options: `--port 9000`,
`--no-browser`.

### Safety

- The server listens on `127.0.0.1` only (not configurable) and rejects
  requests that do not come from its own page.
- The scope gates are the CLI's: `authorized: true`, listed targets only, and
  the active scan needs the toggle *and* `allow_active_scan: true` on the target.
- One scan runs at a time. Finished scans are kept in the scan history (below).

## Usage (command line)

1. Copy the example scope and edit it for assets **you own**:

   ```bash
   cp scope/scope.example.yaml scope/scope.yaml
   # add your targets, then set `authorized: true`
   ```

2. List what is in scope (no scanning):

   ```bash
   python nexus_cli.py --scope scope/scope.yaml --list
   ```

3. Run the pipeline (recon → SAST → AUTHZ → FINANCE → SCA → DAST) and write a JSON report:

   ```bash
   python nexus_cli.py --scope scope/scope.yaml --report out/findings.json -v
   ```

   - Scan a single target: `--target xpark-staging`.
   - Static only (no traffic to the app): `--skip-module recon --skip-module dast`.
   - ZAP active scan (attack payloads) for targets that opt in with
     `allow_active_scan: true`: `--dast-active`.
   - Restrict tools: `--dast-tool nuclei`, `--sca-tool osv-scanner`.

   - Write the HTML report: `--html out/report.html`.
   - Leave the scan out of the history: `--no-history`.

## Authorization and business-logic tests

Whether user B may open user A's invoice depends on what the application is meant
to do, so no scanner can decide it. The `authz` module reads the routes from
`code_path`, follows names across files, and sees which login and role checks run
before each route. It then reports, in the same Finding format as everything else:

- **suspicions** (low to high): no check is visible — missing login, admin route
  without a role check, IDOR, extra fields that raise a role, client-supplied price,
  workflow step without a status check, unsigned webhook;
- **manual tests** (info): a check is visible, but only a test shows if it is right;
- a **route map** with the checks before each route.

Each one carries a test plan: accounts needed, steps, a `curl` request, and what a
safe or vulnerable answer looks like. **Nothing is sent to the application**; run
the tests yourself, on a local or staging copy. A suspicion is not a confirmed
vulnerability. When a test shows the route is safe, mark the finding as a false
positive with that reason, and it stays quiet in later scans.

| Framework | What is read |
|-----------|--------------|
| Express | `app.get`, `router.post`, `.route()`, `app.use`, routers across files |
| Next.js | `app/**/route.ts`, `pages/api`, server actions, `middleware.ts` / `proxy.ts` with matcher, monorepos |

Others (NestJS, Fastify, WordPress, Laravel, Django, Flask, FastAPI, ...) are
recognised and listed as not scanned. [`docs/DESIGN.md`](docs/DESIGN.md) describes how
to add one. Further limits: Express routers loaded dynamically are reported with their
mount point unknown; tRPC and GraphQL operations are not read one by one; a Next.js page
that shows data without a login check is not reported.

## Financial checks

The `finance` module finds the routes that move money (a balance is written, a payment
service is called, or the path says so), follows them into the services they call, also
in other files, and looks for the safeguards such code needs:

| Check | Suspicion when the code shows no ... |
|-------|--------------------------------------|
| `finance-amount` | refusal of zero and negative amounts |
| `finance-limit` | maximum amount, or cap on a refund |
| `finance-overdraft` | comparison of the balance before a debit |
| `finance-race` | lock or conditional update, so that two requests at once spend a balance twice |
| `finance-atomicity` | transaction around several writes |
| `finance-idempotency` | idempotency key or state check against a repeated request |
| `finance-owner` | link between the account in the request and the current user |
| `finance-ledger` | record of the movement |

The results work like those above: suspicions, manual tests where a safeguard is visible,
each with a test plan, and a map of the money routes with their safeguards. A finding
names the file and line of the balance update. **Nothing is sent to the application.**

It reads Express and Next.js code that uses Prisma, Sequelize, Mongoose, TypeORM,
Drizzle, Knex or plain SQL. It works with patterns: safeguards in the database itself
(`CHECK`, `UNIQUE`, triggers) are not seen, and neither are balances under unusual names.
A clean result is therefore no proof, and no replacement for an audit before real money
is involved. Six semgrep rules (`rules/nodejs/finance.yml`) add what is visible in one
place, also in scheduled jobs: floating-point money, writes outside their transaction,
payments without an idempotency key, amounts taken from the request.

## History, comparison and false positives

Each scan is saved in `~/.nexus-cyber-ai` (on Windows
`C:\Users\<you>\.nexus-cyber-ai`), outside the repository because it describes
weaknesses of your products. Change the folder with `NEXUS_DATA_DIR` or
`--data-dir`. To delete a scan, delete its file in `history/`.

The web UI lists earlier scans, compares, marks false positives and opens or
downloads the report. The same from the command line:

```bash
python nexus_history.py list
python nexus_history.py diff OLDER_SCAN latest
python nexus_history.py report latest -o out/report.html
python nexus_history.py findings latest              # shows fingerprints
python nexus_history.py mark latest FINGERPRINT --reason "constant input"
python nexus_history.py unmark FINGERPRINT
```

- Findings are recognized by rule, file and code, not by line number, so moving
  code does not make an old finding look new.
- **Fixed** means the same tool ran again with at least the same rules and URLs
  and no longer reports it. Otherwise the finding is listed as **not rechecked**.
  Keep `code_path` pointing at the same project folder: scanning only a
  subfolder makes findings outside it look fixed.
- A false-positive mark stops applying when the finding gets a higher severity,
  appears more often in the same file, or affects a new URL.
- Values of hard-coded secrets are masked in reports and in the history.

## Testing

```bash
pip install pytest
pytest -q
```

The test suite contacts **no** live targets: network calls are mocked and the
scope gate is verified to fail closed. The bundled rules are tested with the real
semgrep on annotated samples in `tests/fixtures/rules`.

## Safety / Rules of Engagement

- Run exploitation only against a local (Docker) or staging copy — never shared
  production hosting.
- Use dummy data only; no real PII during testing.
- PoCs document a vulnerability and then help fix it — no weaponized payloads.
- Review the hosting provider's AUP before scanning anything hosted there.

See [`docs/DESIGN.md`](docs/DESIGN.md) for the full design and capability tiers.
