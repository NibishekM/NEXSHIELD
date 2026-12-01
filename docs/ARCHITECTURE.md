# NEXSHIELD — System Architecture

> **Status:** Phase 4 Vulnerability Intelligence Engine Implemented (Reporter & Complete UI planned for Phase 5+)  
> **Constraint:** Single integrated Python Flask application in one workspace.

---

## 1. Architectural Principles

1. **Single Integrated Application:** All web routing, Jinja2 template rendering, scanning orchestration, vulnerability analysis, and report generation live inside one Python Flask application.
2. **No Split Frontend/Backend:** There is no separate SPA framework (e.g., Next.js/React), no separate API microservice, and no independent frontend repository.
3. **Clean Internal Boundaries:** Networking (`scanner`), security reasoning (`analyzer`), and output formatting (`reporter`) are isolated into dedicated Python packages under `app/` so each can be tested independently.
4. **Deterministic & Evidence-Based:** Every finding in the UI or exported report must trace back to an observed network response, banner, HTTP header, or verified CVE correlation.

---

## 2. Planned Directory Structure

```text
NEXSHIELD/
├── app.py                        # Entry point (loads .env, calls create_app)
├── config.py                     # BaseConfig, DevelopmentConfig, TestingConfig, ProductionConfig
├── .env.example                  # Placeholder environment template
├── requirements.txt              # Flask, python-dotenv, pytest
├── app/                          # Integrated Flask application
│   ├── __init__.py               # create_app() factory, logging, 404/500 handlers
│   ├── routes/                   # Blueprint routing
│   │   ├── main.py               # /, /health, /configuration
│   │   ├── assessments.py        # /assessments/{new,live,ports,exposures,archive}
│   │   └── reports.py            # /reports/
│   ├── scanner/                  # Phase 3 Implemented:
│   │   ├── models.py             # TargetValidationResult, PortResult, ScanResult
│   │   ├── validator.py          # Strict target authorization & port range validation
│   │   ├── service_probe.py      # Non-destructive protocol identification & banner sanitization
│   │   ├── port_scanner.py       # Bounded TCP connect scanner with deadline & cancellation
│   │   └── engine.py             # ScanEngine orchestration & in-memory history (non-persistent)
│   ├── analyzer/                 # Phase 4 Implemented:
│   │   ├── models.py             # Finding, AnalysisResult, severity/confidence/verification enums
│   │   ├── service_intelligence.py # Conservative banner sanitization & product/version extraction
│   │   ├── catalog.py            # AdvisoryRecord & AdvisoryCatalog (empty by default; no fake CVEs)
│   │   ├── rules.py              # Deterministic rules NEX-RULE-001 through NEX-RULE-005
│   │   └── engine.py             # AnalysisEngine orchestration & bounded in-memory store
│   ├── reporter/                 # Phase 4+ Planned: persistence & report export
│   ├── templates/                # Jinja2 templates (base.html, main/, assessments/, reports/, errors/)
│   └── static/                   # Canonical CSS (tokens, base, layout), JS & brand SVGs
├── assets/brand/                 # Original Phase 1 SVG logo suite & favicon (preserved)
├── docs/                         # Architecture & Design System docs
└── tests/                        # Automated pytest suite (test_app.py)
```

> **Canonical Static Assets:**  
> `tokens.css` and `base.css` were moved from `frontend/static/css/` into `app/static/css/` alongside `layout.css` so Flask serves one canonical stylesheet set without duplicates. The original `assets/brand/` directory remains intact, with copies served under `app/static/brand/`.

---

## 3. Module Responsibilities

| Module | Responsibility | Inputs | Outputs |
| :--- | :--- | :--- | :--- |
| **`app/routes.py`** | HTTP routing, form handling, Jinja2 rendering, live scan status polling | HTTP requests | HTML views, JSON progress payloads |
| **`app/scanner/`** | Target validation, safe TCP port scanning, service banner probing | Hostname/IP, port profile, timeout bounds | Validated target metadata, open port list, raw banners |
| **`app/analyzer/`** | HTTP security header inspection, version parsing, CVE correlation, risk scoring | Open ports, banners, HTTP responses | Structured findings with severity & evidence |
| **`app/reporter/`** | Persisting completed assessments and generating branded reports | Assessment record + findings | Stored archive entries, exportable reports |

---

## 4. End-to-End Data Flow

```text
[User Target Input]
        │
        ▼
[1. Target Validator] ──(invalid/blocked)──▶ [Explicit Error State in UI]
        │ (valid)
        ▼
[2. TCP Port & Service Scanner] ──(live progress)──▶ [Live Scan View]
        │ (open ports + banners)
        ▼
[3. Vulnerability Analyzer]
   ├── HTTP Security Header Inspector
   ├── Service Version Matcher
   └── CVE Correlator & Risk Classifier
        │ (verified findings only)
        ▼
[4. Reporter & Archive]
   ├── Persist Assessment Run
   └── Render Command Center / Port Intelligence / Exposure Registry / Reports
```

---

## 5. Safety & Operational Controls

- **Target Validation:** Reject malformed inputs, empty targets, and out-of-bounds port ranges before any socket is opened.
- **Bounded Concurrency & Global Capacity:** Cap per-scan worker threads (`20`), enforce per-socket timeouts (`1.5s`), and bound simultaneous active scans globally (`SCAN_MAX_ACTIVE_SCANS = 4`, returning HTTP `429` when full).
- **Canonical Duplicate Protection & Dual-Stack Selection:** Active-scan reservations track all validated resolved IPs for a target so aliases (`localhost`, `127.0.0.1`, `::1`) cannot collide. Dual-stack hostnames probe the first OS-resolved validated IP and expose it in `scanned_address`.
- **Deadline & Executor Cleanup:** `run_port_scan()` propagates an effective `threading.Event` on timeout/cancellation and calls `executor.shutdown(wait=False, cancel_futures=True)` so HTTP requests stay bounded, while any in-flight blocking socket finishes within its per-socket timeout.
- **No Unsolicited Exploitation:** NEXSHIELD performs passive/banner and configuration inspection only; it never executes destructive payloads or exploit code.
- **Structured Logging:** Record scan start/stop, validation rejections, and runtime errors without logging sensitive credentials.
