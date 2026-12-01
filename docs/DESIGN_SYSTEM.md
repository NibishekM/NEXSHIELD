# NEXSHIELD — Interface Design System

> **Philosophy:** Premium minimalism meets technical precision.  
> **Implementation:** `frontend/static/css/tokens.css` and `frontend/static/css/base.css`

---

## 1. Design Principles

1. **Editorial Layout & Deliberate Asymmetry:** Primary workspaces pair a wider analytical column (`1.45fr`) with a narrower contextual/telemetry column (`1fr`) rather than uniform 3-card or 4-card rows.
2. **Restrained Surfaces:** Hierarchy is established through typography, spacing, and `1px` hairline borders (`--border-hairline`), not heavy shadows, neon glows, or glassmorphism.
3. **Every Page Feels Like One Product:** All eight planned views (Command Center, New Assessment, Live Scan, Port Intelligence, Exposure Registry, Intelligence Reports, Assessment Archive, System Configuration) share one persistent shell, token set, and typographic rhythm.
4. **Honest Telemetry:** Never render placeholder charts, synthetic vulnerability counts, or mock scan rows. When no data exists, render a purposeful empty state.

---

## 2. Color Tokens

Defined in `frontend/static/css/tokens.css`:

- **Canvas & Surfaces:** `--bg-canvas` (`#111713`), `--bg-surface` (`#1B241D`), `--bg-surface-hover` (`#212C24`), `--bg-surface-sunken` (`#0D120F`).
- **Text:** `--text-primary` (`#F3F5EF`), `--text-secondary` (`#C6CEC3`), `--text-muted` (`#849084`), `--text-inverse` (`#111713`).
- **Accent:** `--accent-primary` (`#C7F36B`), `--accent-primary-hover` (`#D4F788`).
- **Severity Semantics:**
  - `Critical`: `--severity-critical` (`#E05252`) on `--severity-critical-bg`
  - `High`: `--severity-high` (`#E9A23B`) on `--severity-high-bg`
  - `Medium`: `--severity-medium` (`#D8B95A`) on `--severity-medium-bg`
  - `Low / Info`: `--severity-low` (`#849084`) on `--severity-low-bg`
  - `Clear / Verified`: `--severity-clear` (`#C7F36B`) on `--severity-clear-bg`

---

## 3. Typography & Hierarchy

| Level | Font | Size | Weight | Line Height | Tracking |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `h1` Page Title | Space Grotesk | `2rem` (`32px`) | `600` | `1.15` | `-0.025em` |
| `h2` Section Title | Space Grotesk | `1.5rem` (`24px`) | `600` | `1.15` | `-0.025em` |
| `h3` Panel Title | Space Grotesk | `1.25rem` (`20px`) | `600` | `1.15` | `-0.025em` |
| Body Copy | Inter | `1rem` (`16px`) | `400` | `1.55` | `0em` |
| Eyebrow / Label | JetBrains Mono | `0.75rem` (`12px`) | `500` | `1.4` | `0.1em` (uppercase) |
| Technical Data | JetBrains Mono | `0.875rem` (`14px`) | `400–500` | `1.4` | `0.02em` |

---

## 4. Spacing, Sizing & Borders

- **Spacing Scale:** `4px` base unit (`--space-1: 4px` through `--space-20: 80px`).
- **Container:** Max width `1360px` (`--container-max`) with `24px` horizontal padding (`16px` on mobile).
- **Reading Measure:** `72ch` max for prose paragraphs.
- **Border Radius:** Restrained technical corners (`2px` for badges/inputs, `4px`–`6px` for panels/buttons, `8px` max).
- **Borders:** `1px solid` using `--border-hairline` (`18%` Muted Sage) for structural separation and `--border-subtle` (`28%` Muted Sage) for interactive controls.

---

## 5. Component Guidelines

- **Buttons:** Primary actions use Electric Lime (`#C7F36B`) fill with Obsidian (`#111713`) text; secondary actions use transparent/Graphite fill with `--border-subtle`.
- **Badges (`.nex-badge`):** Monospace uppercase/compact pills with `2px` radius and semantic severity tinting.
- **Tables:** Left-aligned text, right-aligned numeric/port columns in `JetBrains Mono`, `1px` bottom hairline dividers, no zebra striping clutter.
- **Forms:** Explicit labels above inputs, monospace helper text for CIDR/port syntax, inline validation messages in `--severity-critical`.

---

## 6. Required System States

Every data-driven view must implement all four states cleanly:

1. **Empty State (`.nex-state-panel`):** Dashed `--border-subtle` container on `--bg-surface-sunken`, clear explanation of what is missing (e.g., no assessments run yet), and a single primary action.
2. **Loading / Active Scan State:** Deterministic progress indicator or subtle pulse in Electric Lime (`#C7F36B`), live status label in `JetBrains Mono`, and no layout shift.
3. **Error State:** Semantic Red (`#E05252`) border/badge, plain-language cause, and actionable recovery step.
4. **Success / Verified State:** Electric Lime (`#C7F36B`) confirmation indicator with timestamp and direct link to the resulting artifact/report.

---

## 7. Responsive & Motion Rules

- **Breakpoints:**
  - `<= 960px`: Asymmetric two-column grids collapse to a single stacked column.
  - `<= 640px`: Container padding tightens to `16px`; display headings step down one scale level.
- **Motion:** Transitions use `cubic-bezier(0.2, 0.8, 0.2, 1)` at `120ms` (color/border) and `200ms` (transform).
- **Accessibility:** Keyboard focus uses a dual-ring (`--focus-ring`: Obsidian gap + Electric Lime outer ring); all animations disable under `@media (prefers-reduced-motion: reduce)`.
