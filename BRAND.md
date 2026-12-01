# NEXSHIELD — Official Brand Guidelines

> **Product:** NEXSHIELD (`NEX`)  
> **Category:** Network Intelligence & Vulnerability Assessment Software  
> **Primary Tagline:** *See beyond the surface.*  
> **Secondary Tagline:** *Discover. Analyze. Defend.*

---

## 1. Brand Identity & Voice

**NEXSHIELD** (`NEX`) is a Python-powered network and web vulnerability assessment application built to identify exposed services, inspect security configurations, correlate potential vulnerabilities, and generate actionable security reports.

### Brand Personality
- **Precise:** Every label, timestamp, port state, and risk classification is factual and verifiable.
- **Restrained:** Editorial clarity over visual noise. No decorative clutter, fake telemetry, or inflated claims.
- **Authoritative:** Calm, technical confidence suited for security practitioners and academic/engineering review.

### Naming Rules
- Always write the full name as **NEXSHIELD** (uppercase) or the short name as **NEX**.
- Never rename, abbreviate differently, or invent alternative taglines.

---

## 2. Visual Philosophy

**Premium minimalism meets technical precision.**

1. **Editorial composition & deliberate asymmetry:** Use structured grids (`1.45fr / 1fr`) and clear typographic hierarchy rather than uniform card grids.
2. **Restrained surfaces:** Rely on `1px` hairline borders and subtle surface contrast (`#111713` vs `#1B241D`) instead of heavy drop shadows, gradients, or glassmorphism.
3. **Purposeful motion:** Micro-interactions communicate state transitions (scanning, completion, error) cleanly and respect `prefers-reduced-motion`.
4. **Evidence-first integrity:** Never display fabricated metrics, placeholder vulnerability counts, or simulated scan findings.

---

## 3. Official Color Palette

| Role | Name | Hex | CSS Token | Usage |
| :--- | :--- | :--- | :--- | :--- |
| Primary Canvas | **Obsidian** | `#111713` | `--color-obsidian` | Application background, primary dark canvas |
| Elevated Surface | **Graphite** | `#1B241D` | `--color-graphite` | Panels, tables, navigation surfaces |
| Primary Accent | **Electric Lime** | `#C7F36B` | `--color-electric-lime` | Primary actions, active indicators, clear/verified states |
| Primary Text | **Soft Ivory** | `#F3F5EF` | `--color-soft-ivory` | Headings, primary copy, high-contrast labels |
| Secondary / Meta | **Muted Sage** | `#849084` | `--color-muted-sage` | Captions, metadata, borders, inactive states |
| Warning / High | **Alert Amber** | `#E9A23B` | `--color-alert-amber` | High-severity findings, caution states, timeouts |
| Critical Finding | **Semantic Red** | `#E05252` | `--color-critical-red` | Critical security findings, validation errors, blocked actions |

### Contrast & Pairing Rules
- Never place **Electric Lime** (`#C7F36B`) text on **Soft Ivory** (`#F3F5EF`); reserve Electric Lime for dark surfaces (`#111713` / `#1B241D`) or as a fill with Obsidian (`#111713`) text.
- Use **Semantic Red** (`#E05252`) strictly for critical findings and error states so its urgency is never diluted.

---

## 4. Typography

| Role | Typeface | CSS Variable | Usage |
| :--- | :--- | :--- | :--- |
| **Headings** | **Space Grotesk** | `--font-display` | Page titles, section headers, editorial callouts |
| **Interface** | **Inter** | `--font-sans` | Body copy, navigation, form controls, descriptions |
| **Technical** | **JetBrains Mono** | `--font-mono` | IP addresses, ports, CVEs, HTTP headers, timestamps, badges |

- Technical identifiers (ports, hostnames, protocols, hashes, timestamps) must always render in **JetBrains Mono**.
- Maintain comfortable line lengths (`72ch` max for prose) and generous line heights (`1.55` for body text).

---

## 5. Logo Suite & Usage

All official vector assets reside in `assets/brand/` with transparent backgrounds and clean geometric paths.

| Asset | File | ViewBox | Primary Use |
| :--- | :--- | :--- | :--- |
| **Standalone Icon** | `assets/brand/nexshield-icon.svg` | `0 0 64 64` | App sidebar mark, splash/empty states, square avatars |
| **Wordmark** | `assets/brand/nexshield-wordmark.svg` | `0 0 280 56` | Compact headers, documentation banners |
| **Horizontal Lockup** | `assets/brand/nexshield-horizontal.svg` | `0 0 340 64` | GitHub README, report headers, top navigation |
| **Favicon** | `assets/brand/favicon.svg` | `0 0 64 64` | Browser tab icon, bookmarks |

### Logo Construction
- **Geometry:** Chamfered hexagonal shield (`#111713` body, `#C7F36B` perimeter stroke) housing an inner Graphite (`#1B241D`) facet and an architectural `N` motif in Electric Lime (`#C7F36B`).
- **Clear Space:** Maintain a minimum clear-space margin equal to `25%` of the shield width on all sides.
- **Minimum Size:** Do not render the standalone icon smaller than `20px × 20px` (use `favicon.svg` for `16px–24px` contexts).
- **Prohibited Modifications:** Do not stretch, rotate, add drop shadows, apply gradients, or recolor the shield outside the official palette.
