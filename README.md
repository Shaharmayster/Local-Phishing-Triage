# Local Phishing Triage

Local Phishing Triage is a localhost-only phishing analysis workstation for controlled email review. It accepts plain-text email exports, scores them with deterministic heuristics, extracts IOCs, applies local policy rules, stores metadata in SQLite, and provides a multi-page analyst workflow for triage, comparison, reporting, and tuning.

The project is intentionally small enough to run locally without external services, but structured enough to feel like a real security tool rather than a single-screen demo.

## Why this project exists

Many phishing review tasks sit in an awkward gap:

- too much work for a one-off script
- too little scope for a full mail security platform
- too sensitive to send to third-party tooling casually

This project fills that gap with a local-first review flow:

- scan suspicious text exports quickly
- preserve only the metadata needed for investigation
- keep scoring explainable and tunable
- support repeatable analyst workflows such as triage, false-positive review, IOC pivots, and reporting

## Product capabilities

- deterministic `0-100` risk scoring with `Low`, `Medium`, `High`, and `Critical` severity bands
- explainable findings with evidence, weight, and analyst guidance
- IOC extraction for URLs, domains, IPs, sender domains, and urgent phrases
- local allowlist and blocklist policy with explicit precedence
- case history with tags, timeline events, and triage state
- false-positive review queue
- side-by-side case comparison
- IOC pivot workflow for finding related cases
- suppression audit for allowlist-hidden findings
- heuristic tuning without changing source code
- sample dataset loading for demos and local validation
- stable JSON export, printable HTML report, and executive CSV export
- persistent `Light / Black` theme toggle across the UI

## Operating model

This application is designed for `127.0.0.1` use by a single local operator.

- uploads are processed in memory
- raw upload files are not written back to disk
- only metadata is persisted
- all data stays on the local machine unless the operator exports it

Default storage path:

- `instance/phishing_detector.db`

## High-level architecture

### `phishing_engine.py`

The scanning engine. It produces the canonical `ScanResult`, including:

- verdict
- score
- severity
- executive summary
- structured findings
- IOC set
- sender domain
- metadata preview and hash
- policy match state

### `storage.py`

The persistence and query layer. It owns:

- SQLite schema and migrations
- case creation and retrieval
- policy rules
- heuristic settings
- triage state
- tags
- timeline events
- dashboard aggregations
- comparison, pivot, audit, and export queries

### `app.py`

The Flask application. It handles:

- routing
- upload validation
- CSRF enforcement
- security headers
- page rendering
- exports

### `phishing_detector.py`

The CLI entry point. It reuses the same scanning engine as the web UI.

## Request flow

1. A `.txt` email is uploaded or loaded from the sample pack.
2. The scanner reads the text in memory.
3. The engine extracts findings, score, severity, and IOCs.
4. Policy rules and heuristic settings are applied.
5. The app stores metadata only:
   - filename
   - 500-character preview
   - SHA-256 hash
   - findings
   - IOCs
   - triage state
   - tags
   - timeline events
6. The case becomes available to the dashboard, compare flow, pivot flow, false-positive queue, reports, and exports.

## Pages and workflows

### `/`

Primary scan page.

What it does:

- accepts `.txt` email uploads
- validates file type and empty uploads
- shows recent cases
- links into the sample-pack workflow

Typical use:

1. Open the page.
2. Upload a plain-text email export.
3. Review the resulting case detail page after redirect.

### `/cases`

Case register.

What it does:

- lists stored cases
- filters by severity, triage status, and tag
- acts as the main entry point into historical investigations

### `/cases/false-positives`

False-positive review queue.

What it does:

- isolates cases marked `False Positive`
- supports tuning review and policy review

### `/cases/<id>`

Case detail page.

What it does:

- shows score, severity, verdict, and executive summary
- lists explainable findings and suppression state
- shows extracted IOCs with pivot links
- supports triage updates
- supports tag add/remove
- shows timeline history
- provides links into compare, JSON export, and printable report flows

Typical use:

1. Review the executive summary and score.
2. Inspect active findings and suppressed findings.
3. Pivot on suspicious IOCs if needed.
4. Update triage status and analyst note.
5. Tag the case for later filtering or reporting.

### `/dashboard`

Operational overview.

What it does:

- shows severity distribution
- shows triage distribution
- lists top sender domains
- lists top findings
- shows rule-hit analytics
- links directly to suppression audit and heuristic tuning

### `/compare?left=<id>&right=<id>`

Case comparison workflow.

What it does:

- compares two distinct cases
- highlights score differences
- shows finding overlap and divergence
- shows IOC overlap and tag overlap

Typical use:

1. Open compare from the navigation or a case page.
2. Select two different case identifiers.
3. Review similarities and differences for clustering or false-positive review.

### `/iocs?type=<type>&value=<value>`

IOC pivot workflow.

What it does:

- finds every case containing a given IOC
- supports relationship hunting across domains, URLs, IPs, and sender indicators

Typical use:

1. Click an IOC from a case page.
2. Review all related cases that share that indicator.

### `/reports/suppressions`

Suppression audit.

What it does:

- shows findings hidden by allowlist policy
- helps review policy cost and suppression drift

### `/heuristics`

Heuristic tuning panel.

What it does:

- displays current scoring weights
- shows the default value for each heuristic
- validates ranges before saving
- enforces `URGENT_LANGUAGE_CAP >= URGENT_LANGUAGE_PER_HIT`
- supports reset to defaults

Typical use:

1. Open the panel.
2. Change one or more weights.
3. Save changes or reset to defaults.
4. Re-scan a known sample to validate the effect.

### `/samples`

Sample-pack workflow.

What it does:

- loads built-in phishing and benign examples
- skips duplicates by default
- supports explicit duplicate loading for deliberate demo resets

Typical use:

1. Open the page.
2. Load the full sample pack or a single named sample.
3. Review the created cases from `/cases` or `/dashboard`.

### `/policy`

Policy management page.

What it does:

- creates allowlist and blocklist rules
- supports `exact` and `suffix` matching
- shows current rules
- supports rule deletion

Policy behavior:

- blocklist wins over everything else
- allowlist suppresses only domain-based findings
- allowlist does not suppress urgent-language, malformed-URL, or direct-IP signals

### `/cases/<id>/export.json`

Machine-readable case export.

What it includes:

- scan metadata
- findings
- IOCs
- triage state
- policy matches
- timeline

### `/cases/<id>/report`

Printable HTML case report.

Typical use:

1. Open the report in the browser.
2. Use browser print to save to PDF if needed.

### `/exports/cases.csv`

Executive CSV export across stored cases.

## CLI workflow

The CLI reuses the same engine as the web app.

Run:

```bash
python3 phishing_detector.py email.txt
python3 phishing_detector.py email_clean.txt
```

Output includes:

- phishing verdict
- score
- severity
- executive summary
- active findings
- policy-suppressed findings, when present

## Setup and run

### Requirements

- Python 3.11 or newer recommended
- Flask 3.x

### Installation

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### Run the web app

```bash
python3 app.py
```

Then open:

- `http://127.0.0.1:5003`

### Run with an explicit local secret

```bash
FLASK_SECRET_KEY=replace-me-local-dev python3 app.py
```

### Run the test suite

```bash
./venv/bin/python -m unittest discover -s tests
```

## Environment variables

- `FLASK_SECRET_KEY`
  Flask session and CSRF signing key. Override the development default for any sustained local use.
- `PHISHING_DETECTOR_DB`
  Optional override for the SQLite database path.

Example:

```bash
FLASK_SECRET_KEY=local-dev-secret \
PHISHING_DETECTOR_DB=instance/phishing_detector.db \
python3 app.py
```

## Data model and retention

Persisted data:

- filename
- normalized preview capped to 500 characters
- SHA-256 content hash
- sender domain
- verdict, score, and severity
- executive summary
- findings
- IOCs
- triage status and analyst note
- tags
- timeline events
- policy rules
- heuristic settings

Not persisted:

- raw uploaded files
- full email body text
- generated PDF files

## Theme behavior

The application includes a global `Light / Black` theme toggle in the shared shell.

- it is available across the full UI
- the choice is stored in `localStorage`
- it does not affect scoring, policy, exports, or storage
- the printable report remains readable in browser view and print output

## Repository layout

```text
app.py                Flask application and routes
phishing_engine.py    scanning engine and heuristics
storage.py            SQLite schema, persistence, and queries
phishing_detector.py  CLI entry point
sample_pack.py        built-in demo samples
templates/            UI templates
static/               CSS and JavaScript assets
tests/                unit and route tests
instance/.gitkeep     placeholder for the runtime database directory
```

## Repository hygiene

This repository is intended to be publishable as code and documentation only.

Files that are intentional to keep in version control:

- `email.txt`
- `email_clean.txt`
- `sample_pack.py`
- `instance/.gitkeep`
- test files

Files that must stay out of version control:

- virtual environments
- SQLite databases, journals, WAL, and SHM files
- `__pycache__` and tool caches
- screenshots and exploratory local assets
- exports, reports, logs, and generated PDFs
- local environment files
- editor and IDE metadata

Current ignore policy is enforced in:

- `.gitignore`
- `.dockerignore`

`Pics/` is treated as a local screenshot/artifact directory and is not part of the publishable product surface.

## Security summary

- localhost-only operating model
- `.txt` upload validation
- `256 KB` upload size limit
- in-memory upload processing
- CSRF protection on every `POST` route
- security headers on every response
- read-only `GET` routes
- metadata-only persistence

Read [SECURITY.md](SECURITY.md) for concrete controls, residual risk, and operational guidance.

## What this project is not

- not a mail gateway
- not a `.eml` or `.msg` parser
- not a malware detonation sandbox
- not a multi-user SOC platform
- not an auth-enabled internet-facing service
- not a substitute for enterprise email enforcement or telemetry systems
