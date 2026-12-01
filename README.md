<p align="left">
  <img src="assets/brand/nexshield-horizontal.svg" alt="NEXSHIELD — Discover. Analyze. Defend." width="340" />
</p>

# NEXSHIELD (`NEX`)

**Network Intelligence & Vulnerability Assessment Software**  
*See beyond the surface.* · *Discover. Analyze. Defend.*

NEXSHIELD is a Python-powered network and web vulnerability assessment application designed to identify exposed services, inspect security configurations, correlate potential vulnerabilities, and generate actionable security reports within a single integrated Flask workspace.

> **Project Status:** **Completed Integrated Flask Application (102 Passing Tests)**
> NEXSHIELD delivers bounded local/private-lab TCP scanning (`app/scanner/`), evidence-driven vulnerability intelligence (`app/analyzer/`), eight responsive UI screens, HTTP/CSRF security hardening, and SHA-256-hashed production/development dependency lockfiles.

---

## Objectives

1. **Surface Discovery:** Validate targets safely and enumerate exposed TCP ports and active services.
2. **Configuration Inspection:** Analyze HTTP security headers, TLS/service banners, and exposed software versions.
3. **Vulnerability Correlation:** Map observed service fingerprints to known CVE patterns and structured risk classifications.
4. **Actionable Reporting:** Produce clear, auditable assessment reports without fabricated metrics or inflated severity claims.
5. **Cohesive Engineering:** Deliver all scanning, analysis, reporting, and UI in one clean, modular Python Flask application.

---

## Implemented Capabilities

- **Eight Integrated Interface Screens:**
  1. **Command Center (`/`)** — Operational overview, engine readiness, and recent session runs.
  2. **New Assessment (`/assessments/new`)** — Target validation, port selection, and explicit authorization confirmation.
  3. **Live Scan (`/assessments/live`)** — Scan execution telemetry, observed port states, and sanitized banners.
  4. **Port Intelligence (`/assessments/ports`)** — Filterable port/service evidence across stored session scans.
  5. **Exposure Registry (`/assessments/exposures`)** — Evidence-backed findings with severity, confidence, and verification status filters.
  6. **Assessment Archive (`/assessments/archive`)** — Bounded in-memory session scan history and status filtering.
  7. **Intelligence Reports (`/reports/`)** — Auditable assessment summary reports with print view and JSON export.
  8. **Configuration (`/configuration`)** — Read-only display of enforced runtime limits and target scope policy.
- **Controlled Network Scanner:** Private/local target validation, bounded synchronous TCP connect scanning, and non-destructive banner/service identification.
- **Conservative Vulnerability Intelligence:** Deterministic rule-based classification distinguishing `verified_vulnerability`, `potential_vulnerability`, `exposure_risk`, and `security_observation`.
- **Web & API Security Hardening:** Restrictive CSP (`script-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, conditional HSTS, same-origin (`Origin`/`Referer`) and `application/json` checks on API POST routes, and 1 MiB request size limits with custom 413 handling.
- **Reproducible Dependency Management:** Separated `requirements.txt` / `requirements-dev.txt` with SHA-256-hashed `requirements.lock` and `requirements-dev.lock` files.

---

## Architecture Overview

NEXSHIELD follows a **single-workspace integrated Flask architecture**:

```text
NEXSHIELD/
├── app.py                     # Flask entry point (loads .env, initializes app)
├── config.py                  # Environment configs (Development, Testing, Production)
├── .env.example               # Environment variable template (no real secrets)
├── requirements.txt           # Production runtime dependencies (Flask, python-dotenv)
├── requirements-dev.txt       # Development & testing dependencies (includes -r requirements.txt)
├── requirements.lock          # Locked production runtime dependencies with SHA-256 hashes
├── requirements-dev.lock      # Locked development & testing dependencies with SHA-256 hashes
├── app/                       # Integrated Flask application
│   ├── __init__.py            # Application factory, logging, error handlers
│   ├── routes/                # Blueprints: main, assessments, reports
│   ├── scanner/               # Target validation, bounded TCP scanner & service probing
│   ├── analyzer/              # Evidence-driven vulnerability intelligence & rules engine
│   ├── reporter/              # Reserved reporter package
│   ├── templates/             # Jinja2 templates (base shell, 8 screens, 404/413/500)
│   └── static/                # Canonical CSS (tokens/base/layout), JS & brand SVGs
├── assets/brand/              # Original Phase 1 SVG logo suite & favicon
├── docs/                      # Architecture & Design System documentation
├── tests/                     # Automated pytest suite
├── BRAND.md                   # Official brand guidelines
└── .gitignore                 # Environment, cache, log & artifact exclusions
```

For full module boundaries and data flow, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).  
For typography, color tokens, and UI rules, see [docs/DESIGN_SYSTEM.md](docs/DESIGN_SYSTEM.md) and [BRAND.md](BRAND.md).

---

## Technology Stack

- **Backend & Core Engine:** Python 3.11+, Flask, Jinja2
- **Frontend:** Semantic HTML5, CSS Custom Properties (`tokens.css` / `base.css`), Vanilla JavaScript
- **Networking & Analysis:** Python standard library (`socket`, `ipaddress`, `concurrent.futures`, `urllib.parse`)

---

## Safety & Authorization Scope

NEXSHIELD is built strictly for **authorized network assessment, educational cybersecurity research, and defensive hardening**.

- Only scan hosts, domains, or IP ranges you own or have explicit written authorization to assess.
- The scanner enforces safe concurrency, explicit timeouts, and input validation to prevent unintended network disruption.
- NEXSHIELD never fabricates findings or simulates vulnerabilities.

---

## Installation & Usage

### 1. Create and Activate a Virtual Environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 2. Install Dependencies

**Reproducible installation (recommended, hash-verified):**

For production runtime only:

```powershell
pip install --require-hashes -r requirements.lock
```

For development and automated testing:

```powershell
pip install --require-hashes -r requirements-dev.lock
```

**Unpinned range installation (flexible):**

- Production only: `pip install -r requirements.txt`
- Development and testing: `pip install -r requirements-dev.txt`

### 3. Configure Environment Variables

Copy `.env.example` to `.env` for local development:

```powershell
Copy-Item .env.example .env
```

For production deployments, set `NEXSHIELD_ENV=production` and provide a strong random `NEXSHIELD_SECRET_KEY`.

### 4. Start the Flask Application

```powershell
python app.py
```

The application starts on `http://127.0.0.1:5000` by default.

### 5. Health Check & Testing

- **Health Endpoint:** `GET /health` returns `{"status": "ok", "service": "NEXSHIELD", "short_name": "NEX", "version": "0.3.0-scanner"}`.
- **Run Tests:**

```powershell
.\.venv\Scripts\pytest.exe -v
```

### Core Scanner Scope & Rules (Phase 3)

- **Authorized Targets Only:** Restricted to `localhost`, `127.0.0.1`, `::1`, and RFC 1918 / ULA private lab networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`). Public IPs, public hostnames, multicast, link-local, unspecified, and mixed-resolution targets are rejected.
- **Port Selection:** Accepts individual ports, lists, and bounded ranges (`1–65535`, max `100` ports per scan); defaults to 17 common ports.
- **Hard Limits:** Default socket timeout `1.5s` (max `5.0s`), max per-scan concurrency `20` threads, max global concurrent active scans `4` (`SCAN_MAX_ACTIVE_SCANS`, returning HTTP `429` when exceeded), max `100` ports per scan, max synchronous scan duration `30.0s`, and banner capture capped at `256` bytes.
- **Duplicate & Dual-Stack Behavior:** Active-scan duplicate protection keys on the full set of validated resolved IP addresses (so `localhost`, `127.0.0.1`, and `::1` cannot run concurrently). For dual-stack hostnames, the scanner probes the first OS-resolved validated address and records it in `scanned_address` rather than multiplying traffic across every address family.
- **Cancellation & Thread Cleanup:** On scan timeout or cancellation, an internal `threading.Event` is signaled and queued futures are cancelled (`executor.shutdown(wait=False, cancel_futures=True)`). Python cannot forcibly interrupt an in-flight blocking socket call, so any already-running socket finishes within its configured per-socket timeout.
- **Result States:** `open`, `closed`, `filtered_or_unreachable`, and `error`. An `open` port indicates a reachable TCP service only; **it does not automatically indicate a vulnerability**.
- **Service Identification:** Strictly non-destructive and evidence-based (`http`, `ssh`, `ftp`, `smtp`, `mysql`, `redis`, or `unknown`). Never assumes a service from port number alone.
- **Persistence Limitation:** Scan results are stored in memory only (max `50` recent scans) and are **not persistent** across application restarts.

### Scanner API Endpoints

- `POST /assessments/api/validate-target` — Body: `{"target": "127.0.0.1"}`
- `POST /assessments/api/scans` — Body: `{"target": "127.0.0.1", "ports": "22,80,8000-8002"}` → `201` with structured `ScanResult`
- `GET /assessments/api/scans` — Lists recent in-memory scans (`"persistent": false`)
- `GET /assessments/api/scans/<scan_id>` — Retrieves a specific scan result or `404`

### Vulnerability Intelligence & Findings Engine (Phase 4)

- **Evidence-First Classification:** Distinguishes between `verified_vulnerability`, `potential_vulnerability`, `exposure_risk`, and `security_observation`. Never labels an open port alone as a confirmed vulnerability.
- **Detection Rules:**
  - `NEX-RULE-001` — Cleartext protocol exposure (`ftp`, `telnet`, unencrypted `http` from observed banners).
  - `NEX-RULE-002` — Sensitive service exposure (`redis`, `mysql`, `postgresql`, `mongodb`, `elasticsearch`, `smb`, `rdp`, `ssh`).
  - `NEX-RULE-003` — Legacy protocol indicators (`SSH-1.x` excluding `SSH-1.99`, `HTTP/1.0`).
  - `NEX-RULE-004` — Incomplete service identification (`unknown` open ports).
  - `NEX-RULE-005` — Advisory version correlation (against loaded local `AdvisoryRecord` entries only).
- **Severity vs. Confidence:** Severity (`Critical`–`Informational`) reflects potential impact, while Confidence (`High`/`Medium`/`Low`) reflects evidence certainty. Banner-based version matches always carry `Low` confidence (`potential_vulnerability`).
- **Advisory Catalog Coverage:** Ships with an empty local catalog (`unavailable_no_local_feed`) by default; never fabricates CVEs or makes live external API calls during scans.
- **Analysis API Endpoints:**
  - `POST /assessments/api/scans/<scan_id>/analyze` — Analyzes a stored `ScanResult` and returns `AnalysisResult`.
  - `GET /assessments/api/scans/<scan_id>/findings` — Retrieves stored findings for a scan.
  - `GET /assessments/api/scans/<scan_id>/findings/<finding_id>` — Retrieves a single finding.
  - `GET /assessments/api/advisory-status` — Reports local advisory catalog coverage.

### Live Mode & Demo Mode

NEXSHIELD supports both **Live Mode** and **Demo Mode** via the `LIVE | DEMO` toggle in the interface (`POST /mode`):

- **Unified Interface:** Both modes share the exact same application UI, Jinja2 templates, and CSS design system. Demo Mode does not use a separate frontend.
- **Live Mode:** Runs the standard local/private network assessment workflow using in-memory scan and analysis storage.
- **Demo Mode:** Displays two deterministic illustrative sample assessments clearly labelled with `DEMO DATA` and `[DEMO SAMPLE]` indicators. Demo findings are derived using the existing analysis engine; they are illustrative only and must not be represented as actual scans or verified real-world vulnerabilities.
- **Read-Only Enforcement:** Demo Mode is strictly read-only. Mutating scanner and analysis POST operations are blocked with HTTP `403` and error code `DEMO_MODE_READ_ONLY`:
  - `POST /assessments/api/validate-target`
  - `POST /assessments/api/scans`
  - `POST /assessments/api/scans/<scan_id>/analyze`
- **Report & Export Identification:** Reports and JSON exports explicitly identify illustrative data using `demo_mode` and `illustrative_sample` flags.

### Scope & Known Limitations

- **Private & Local Targets Only:** Public IP addresses and public hostnames are rejected; only `localhost`, loopback (`127.0.0.0/8`, `::1/128`), RFC 1918 private networks, and ULA (`fc00::/7`) are permitted.
- **In-Memory Bounded Storage:** Scan and analysis history are stored in memory only (max `50` recent scans) with no persistent database; data is cleared on restart.
- **Empty Default Advisory Catalog:** Ships with `unavailable_no_local_feed` (`0` records) and makes no live external CVE feed queries.
- **No TLS/HTTPS Certificate Fingerprinting:** Service identification inspects initial/plaintext TCP banners only.
- **Conservative Rule-Based Assessment:** Findings are evidence-backed observations and exposure rules; NEXSHIELD is not a substitute for a full professional penetration test.

### Production Deployment Notes

- **WSGI Server Required:** `python app.py` runs Flask's built-in development server for local development only. Production deployments must use a production WSGI server (such as Gunicorn or Waitress).
- **Environment & Secret Key:** Set `NEXSHIELD_ENV=production` and configure a strong, non-placeholder random `NEXSHIELD_SECRET_KEY`.
- **HTTPS / TLS Termination:** Production deployments must terminate HTTPS/TLS so `SESSION_COOKIE_SECURE` and HSTS (`Strict-Transport-Security`) operate as intended.
- **Reverse-Proxy Trust (`ProxyFix`):** If deployed behind a reverse proxy, wrap the WSGI app with `werkzeug.middleware.proxy_fix.ProxyFix` configured to trust **only** the exact known proxy hop counts (never trust arbitrary forwarded headers).

### Implementation & Verification Status

- **Implemented:** Brand & design system, integrated Flask application factory, bounded TCP scanner, conservative vulnerability intelligence engine, all eight responsive UI screens, print/JSON report export, HTTP/CSP/CSRF web security hardening, and SHA-256-hashed production and development dependency lockfiles.
- **Automated Test Suite:** `102` passing tests (`0` failed, `0` skipped) via `.\.venv\Scripts\pytest.exe -v`.
