# SecPulse — Automated Web, API & Cloud Recon / Pentest & SOC Detection Toolkit

> **Lab-scoped by design.** Every active check runs **only** against the bundled,
> intentionally-vulnerable demo target (shipped via Docker Compose) or an
> explicitly-authorized `localhost` host. The safe-mode allowlist defaults to
> `http://127.0.0.1:8080`, and both the Go and Python components **refuse** to
> touch any host that is not on the allowlist.

SecPulse is an end-to-end offensive-and-defensive pipeline in **Go, Python, Bash
and Docker**. It discovers endpoints, runs authenticated pentest checks, audits
cloud/config files, chains low-severity issues into realistic attack paths,
produces a sanitized reproducible PoC report, runs a SOC detection pipeline over
the target's own logs, measures detection coverage, and triages everything with
an LLM (with a deterministic offline fallback). It can then **retest** a patched
build and prove each fix.

---

## Architecture

```text
                              ┌───────────────────────────────────────────────┐
                              │                  SecPulse CLI                   │
                              │                (secpulse/cli.py)                │
                              └───────────────────────────────────────────────┘
                                                   │ orchestrates
        ┌──────────────────────┬───────────────────┼───────────────────┬────────────────────────┐
        ▼                      ▼                   ▼                   ▼                        ▼
┌───────────────┐    ┌──────────────────┐  ┌───────────────┐  ┌────────────────┐    ┌────────────────────┐
│  Go recon     │    │ Python pentest   │  │ Cloud/config  │  │ Bug-chaining   │    │  SOC detection     │
│ (concurrent)  │    │ auth/RBAC/IDOR/  │  │ audit         │  │ correlation    │    │  + coverage matrix │
│ endpoints,    │    │ weak-JWT         │  │ IAM/bucket/env/│  │ (attack paths) │    │ (reads JSON logs)  │
│ headers/CORS, │    │ (scanner.py)     │  │ docker         │  │ (chainer.py)   │    │ (soc_detector.py)  │
│ fuzz SQLi/XSS │    │                  │  │ (cloud_audit)  │  │                │    │                    │
└───────┬───────┘    └────────┬─────────┘  └───────┬───────┘  └───────┬────────┘    └─────────┬──────────┘
        │  findings           │  findings          │ findings         │ chains                │ alerts
        └─────────────────────┴────────────────────┴──────────────────┴───────────────────────┘
                                                   │
                                                   ▼
                              ┌───────────────────────────────────────────────┐
                              │  Reporter (sanitized JSON + Markdown PoC)       │
                              │  + LLM triage (schema-validated, cross-checked, │
                              │    deterministic fallback)                      │
                              └───────────────────────────────────────────────┘
                                                   │
                     reports/latest_report.{json,md}, soc_alerts.json,
                     soc_coverage.md, triage.json, retest_report.{json,md}

               ┌──────────────────────────────────────────────────────────────┐
               │   demo_target/  —  intentionally vulnerable Flask app          │
               │   PATCHED=false → vulnerable   |   PATCHED=true → hardened      │
               │   emits structured JSON access/auth logs consumed by the SOC   │
               └──────────────────────────────────────────────────────────────┘
```

---

## Quick start

Pick one of the three paths below. All three produce the same reports in
`./reports/`.

### A) Docker + Docker Compose (recommended)

```bash
# Build images and run the full scan against the bundled vulnerable target.
docker compose up --build --abort-on-container-exit

# Reports land in ./reports/ (mounted volume).
cat reports/soc_coverage.md

# Retest against the PATCHED build:
PATCHED=true docker compose run --rm secpulse \
  python -m secpulse.cli --retest --target http://demo-target:8080
```

### B) Linux / macOS (one command)

```bash
python3 -m pip install -r requirements.txt
chmod +x scripts/run_demo.sh
./scripts/run_demo.sh
```

### C) Windows (PowerShell)

```powershell
python -m pip install -r requirements.txt
.\scripts\run_demo.ps1
```

> The demo script builds the Go recon binary (if Go is installed), launches the
> vulnerable target, generates attack + brute-force traffic, runs the full
> pipeline, then restarts the target in **patched** mode and retests. If Go is
> not installed, the Python pipeline still runs and simply skips recon.

### Manual / piecemeal

```bash
# 1. Build the Go recon CLI
cd cmd/secpulse-recon && go build -o ../../bin/secpulse-recon . && cd ../..

# 2. Start the vulnerable target (separate terminal)
LOG_FILE="$PWD/demo_target/logs/access.jsonl" python3 demo_target/app.py

# 3. Run the full pipeline
python3 -m secpulse.cli --target http://127.0.0.1:8080 \
  --recon-bin "$PWD/bin/secpulse-recon" \
  --logs "$PWD/demo_target/logs/access.jsonl"

# 4. Recon only (Go), raw JSON:
./bin/secpulse-recon --target http://127.0.0.1:8080
```

---

## Features

| Area | What it does | Module |
|------|--------------|--------|
| **Recon & fuzzing** | Concurrent endpoint discovery, header/CORS/rate-limit checks, exposed debug/docs/`.env`/`.git` routes, port probing, benign SQLi/XSS reflection fuzzing | `cmd/secpulse-recon` (Go) |
| **Auth / RBAC** | Unauthenticated access, weak-JWT (`alg:none`/unverified), IDOR via `user_id` tampering, vertical RBAC bypass (`/admin` as normal user) | `secpulse/scanner.py` |
| **Cloud / config** | Public buckets, wildcard IAM (`Action:*`/`Resource:*`), hardcoded secrets, missing TLS/auth, privileged containers, mounted docker.sock | `secpulse/cloud_audit.py` |
| **Bug chaining** | Correlates low-severity findings into ordered multi-step attack paths with ASCII diagrams | `secpulse/chainer.py` |
| **PoC reporting** | Sanitized (tokens/secrets/PII redacted) JSON + Markdown, CVSS-style severity, dev-ready remediation | `secpulse/reporter.py` |
| **Retest** | Re-runs only previously-failing checks against a patched target; marks `FIXED`/`STILL_VULNERABLE` | `secpulse/retester.py` |
| **SOC detection** | Enriches JSON logs, runs brute-force / SQLi / XSS / scan-burst / RBAC / IDOR rules, builds a coverage matrix | `secpulse/soc_detector.py` |
| **LLM triage** | Schema-validated, cross-checked against raw finding IDs, deterministic offline fallback | `secpulse/llm_triage.py` |

---

## Sample terminal output

```text
==> Running SecPulse full pipeline (vulnerable target)
[secpulse] target=http://127.0.0.1:8080 (safe-mode allowlist=('127.0.0.1', 'localhost', '::1', 'demo-target'))
[secpulse] findings=44 chains=4 alerts=11 detection_rate=100% triage_provider=none
[secpulse] reports written to ./reports/

==> Running SecPulse retest (patched target)
[retest] fixed=3 still_vulnerable=0 retested=3
Retest exit code: 0 (0 = all previously-failing checks now fixed)
```

---

## Sample PoC report snippet (`reports/latest_report.md`)

```text
### CHAIN-001 — Exposed API schema to privileged data exposure  (`Critical`)

Impact: Full disclosure of all user records including sensitive PII.

[1] Exposed OpenAPI/debug endpoint reveals internal routes
        |
        v
   [2] Discovered /admin/users route
        |
        v
   [3] Missing server-side RBAC check
        |
        v
   [4] Privileged user data (incl. SSNs) exposed to a normal user
```

```text
### AUTH-004 — Vertical RBAC bypass: admin endpoint served to normal user  (`Critical`)

- Category: authorization
- Location: `GET /admin/users`
- Source: scanner

A standard-user token retrieved the admin-only user list (incl. SSNs).

Evidence (sanitized):
{ "role": "user", "status": 200, "users_returned": 3 }

Remediation: Enforce role checks server-side using a trusted role source, not the JWT claim.
```

> All evidence passes through a central sanitizer — JWTs, Bearer tokens, AWS/Stripe
> keys, passwords-in-URLs and SSNs are redacted before anything is written to disk.

---

## Detection Coverage Matrix snippet (`reports/soc_coverage.md`)

```text
# SOC Detection Coverage Matrix

- Attacks run: 6  |  Detected: 6  |  Gaps: 0  |  Detection rate: 100%

| Attack     | Expected rule   | Rule name                           | Result      |
|------------|-----------------|-------------------------------------|-------------|
| ATT-BRUTE  | R-BRUTE-FORCE   | Brute-force login spike             | ✅ DETECTED |
| ATT-IDOR   | R-IDOR          | Insecure direct object reference    | ✅ DETECTED |
| ATT-RBAC   | R-RBAC-BYPASS   | Privilege escalation / RBAC bypass  | ✅ DETECTED |
| ATT-SCAN   | R-SCAN-BURST    | Anomalous endpoint scan / 4xx burst | ✅ DETECTED |
| ATT-SQLI   | R-SQLI          | SQL injection payload               | ✅ DETECTED |
| ATT-XSS    | R-XSS           | XSS injection payload               | ✅ DETECTED |
```

A `GAP` row appears whenever an attack was executed but no detection rule fired —
the matrix is designed to surface blind spots, not just successes.

---

## LLM-assisted triage

Set exactly one of `GROQ_API_KEY`, `GEMINI_API_KEY`, or `OPENAI_API_KEY` in
`.env` to enable AI triage. Output is:

1. **Schema-validated** against `TRIAGE_SCHEMA` (jsonschema) — malformed model
   output is rejected.
2. **Cross-checked** — any `finding_id` the model references that isn't a real
   finding is dropped (`_meta.dropped_claims`).
3. **Fallback-safe** — with no key, a timeout, or invalid output, a deterministic
   rule-based engine runs instead, so triage **always** produces valid results
   offline.

---

## Project layout

```text
SecPulse/
├── README.md
├── docker-compose.yml
├── Dockerfile
├── requirements.txt
├── .env.example
├── .gitignore
├── demo_target/
│   ├── app.py                      # intentionally vulnerable Flask app (PATCHED toggle)
│   ├── requirements.txt
│   └── configs/                    # sample IAM / bucket / env / docker configs
├── cmd/secpulse-recon/             # Go recon + fuzzing CLI
│   ├── go.mod
│   └── main.go
├── secpulse/                       # Python pipeline
│   ├── cli.py  scanner.py  cloud_audit.py  chainer.py
│   ├── reporter.py  retester.py  soc_detector.py  llm_triage.py  schemas.py
├── scripts/
│   ├── run_demo.sh                 # Linux/macOS orchestration
│   └── run_demo.ps1                # Windows PowerShell orchestration
├── tests/                          # pytest: chaining, detection, sanitization, LLM fallback
└── .github/workflows/ci.yml        # go build + pytest + end-to-end dry run
```

---

## Testing

```bash
pip install -r requirements.txt
pytest tests/ -q
```

CI (`.github/workflows/ci.yml`) runs `go vet`/`go build`, the pytest suite, and a
full end-to-end dry run that asserts findings and attack chains are produced.

---

## Safety & ethics

- **Allowlist enforced in code.** `cmd/secpulse-recon` and `secpulse/scanner.py`
  both refuse any target not on the safe-mode allowlist. Extending it requires an
  explicit `--allow-host` plus `--i-have-authorization` (Go) / `--allow-host`
  (Python).
- **No destructive payloads.** Fuzzing payloads are reflection/error probes, not
  exploitation payloads.
- **Secrets never leave the box.** All report evidence is sanitized.
- Use SecPulse only against systems you own or are explicitly authorized to test.
  The bundled demo target exists so you never need anything else.

## License

MIT — see headers. Provided for educational and authorized security-testing use only.
