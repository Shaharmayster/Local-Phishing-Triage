# Security Notes

## Security baseline

This application is designed for `127.0.0.1` analyst use and intentionally avoids remote integrations, multi-user auth, or raw email retention. The security posture is therefore centered on input handling, local persistence, safe browser defaults, and avoiding misleading behavior.

## Current controls

### 1. Local-only operating model

- Flask is intended to run on `127.0.0.1`
- there is no authentication or authorization layer
- the UI, exports, and policy controls assume a trusted local operator

Residual risk:

- anyone with access to the host session can access the local case store

### 2. Upload handling

- only `.txt` uploads are accepted
- request size is capped at `256 KB`
- uploads are processed in memory
- raw upload files are not written back to disk

Residual risk:

- heuristic parsing still processes untrusted text and should not be treated as a hardened parser for adversarial document formats

### 3. Stored data minimization

- only a normalized preview and SHA-256 hash are stored
- full email bodies are intentionally not retained
- tags, findings, IOCs, triage state, and timeline metadata are persisted

Residual risk:

- even a 500-character preview can contain sensitive fragments; use a dedicated local workstation for regulated or confidential content

### 4. Safe HTTP behavior

- CSRF validation is required for all `POST` routes
- `GET` routes are read-only and do not generate audit or timeline side effects
- `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Cache-Control: no-store` are set for all responses

Residual risk:

- exported JSON, CSV, or browser-printed reports can still be handled outside the application's control

### 5. Policy and heuristic controls

- allowlist and blocklist policy uses explicit precedence, with blocklist wins
- allowlist suppression is limited to domain-based findings
- heuristic tuning is range-validated
- urgent-language tuning enforces `cap >= per-hit`
- reset-to-defaults is available to undo unsafe local tuning

Residual risk:

- overly permissive policy rules or badly tuned weights can still degrade detection quality even if the application remains technically functional

### 6. Sample pack behavior

- sample imports default to `load missing only`
- duplicate imports require an explicit opt-in

Residual risk:

- sample data can still pollute local metrics if duplicates are intentionally allowed

## Operational guidance

- keep the app bound to `127.0.0.1`
- set `FLASK_SECRET_KEY` explicitly for sustained local use
- keep `instance/*.db` out of version control
- review allowlist rules regularly through the suppression audit page
- use heuristic tuning sparingly and verify changes against known samples
- do not rely on this project as the sole control for real-world mail delivery decisions
