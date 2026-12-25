---
version: alpha
name: Obsidian Glass
description: Dark frosted-glass / Liquid Glass design system for PrismOSINT Operate-mode reconnaissance console.
colors:
  bg-canvas: "#070B12"
  bg-elevated: "#0E1522"
  surface-glass: "#141D2E"
  border-subtle: "#263248"
  text-primary: "#EDF2F7"
  text-secondary: "#94A3B8"
  text-muted: "#64748B"
  accent: "#38BDF8"
  accent-strong: "#0EA5E9"
  verdict-confirmed: "#34D399"
  verdict-candidate: "#FBBF24"
  verdict-conflicting: "#FB7185"
  verdict-blocked: "#F97316"
  verdict-error: "#EF4444"
  verdict-muted: "#64748B"
typography:
  headline-lg:
    fontFamily: "Inter, ui-sans-serif, system-ui, sans-serif"
    fontSize: 24px
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: -0.02em
  headline-md:
    fontFamily: "Inter, ui-sans-serif, system-ui, sans-serif"
    fontSize: 16px
    fontWeight: 600
    lineHeight: 1.35
    letterSpacing: -0.01em
  body-md:
    fontFamily: "Inter, ui-sans-serif, system-ui, sans-serif"
    fontSize: 14px
    fontWeight: 400
    lineHeight: 1.5
  body-sm:
    fontFamily: "Inter, ui-sans-serif, system-ui, sans-serif"
    fontSize: 12px
    fontWeight: 400
    lineHeight: 1.45
  mono-sm:
    fontFamily: "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 1.5
  label-xs:
    fontFamily: "Inter, ui-sans-serif, system-ui, sans-serif"
    fontSize: 11px
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: 0.06em
rounded:
  sm: 8px
  md: 12px
  lg: 16px
  xl: 20px
  full: 9999px
spacing:
  xs: 4px
  sm: 8px
  md: 16px
  lg: 24px
  xl: 32px
components:
  glass-panel:
    backgroundColor: "{colors.surface-glass}"
    rounded: "{rounded.lg}"
    padding: 16px
  button-primary:
    backgroundColor: "{colors.accent-strong}"
    textColor: "{colors.bg-canvas}"
    rounded: "{rounded.sm}"
    padding: 10px
  status-pill:
    rounded: "{rounded.full}"
    padding: 4px
---

# PrismOSINT — Obsidian Glass

## Overview
A calm, high-precision **dark frosted-glass** (`Liquid Glass`) workspace tuned for extended defensive OSINT triage. Surfaces rely on deep slate-navy depth, restrained `backdrop-filter: blur(18px)` translucency, crisp `1px` specular borders, and a single cool sky accent (`#38BDF8`) reserved for primary actions and active selections. Semantic colors belong strictly to **verdicts** and **entity node types**—never decoration.

## Colors
- **Canvas (`#070B12`)** & **Elevated (`#0E1522`)**: Deep atmospheric obsidian-slate base with subtle radial cyan/slate ambient light behind glass surfaces (no garish purple/neon gradients).
- **Glass Surface (`#141D2E` at 62–72% opacity)**: Translucent panels with `1px solid rgba(255, 255, 255, 0.09)` borders and subtle top-edge inner highlight.
- **Primary Accent (`#38BDF8` / `#0EA5E9`)**: Active nav tab, focus ring, primary CTA, verified `rel="me"` accents.
- **Verdict Palette (WCAG AA on dark glass):** Confirmed `#34D399`, Candidate `#FBBF24`, Conflicting `#FB7185`, Blocked `#F97316`, Error `#EF4444`, Muted/Skipped/Not Found `#64748B`.

## Typography
- Clean sans UI headings/labels paired with **tabular monospace** (`JetBrains Mono` / `ui-monospace`) for entity IDs, URLs, pHashes, HTTP statuses, and `diagnostic_reason` fields so values scan cleanly in aligned columns.

## Layout
- Fixed compact left rail or top glass navigation bar (5 views) + responsive fluid workspace filling `1440px` cleanly and gracefully collapsing on narrower viewports.
- Maximum two nested visual layers (canvas -> glass panel -> flat interactive rows) to preserve clarity and avoid nested-card clutter.

## Elevation & Depth
- Layered atmospheric blur (`backdrop-blur-lg`), hairline inner top highlight (`inset 0 1px 0 rgba(255,255,255,0.08)`), and soft ambient drop shadow (`0 12px 32px rgba(0,0,0,0.45)`).

## Shapes
- Panels: `16px` rounded corners (`rounded-2xl`).
- Inputs & buttons: `8px–12px`.
- Verdict pills & OPSEC badges: `full` pill radius.

## Components
- **OPSEC Lock Badge:** High-visibility pill reading `SILENT-ONLY` with lock icon; turns amber warning if user explicitly enables `allow_loud`.
- **Evidence Row:** Single-line scannable verdict pill, source tool badge, entity value (monospace), confidence bar, and concise `diagnostic_reason` with one-click copy.
- **Entity Graph Drawer:** Right-aligned frosted glass panel detailing raw structured `Evidence`, extracted links, and pivot action buttons.

## Do's and Don'ts
- **Do** preserve high contrast (`>= 4.5:1`) for all primary and secondary text over blurred surfaces.
- **Do** render untrusted scraped content strictly as escaped text inside React JSX.
- **Do** honor `prefers-reduced-motion` for transitions and graph settling animations.
- **Don't** use generic purple-pink gradients, rainbow borders, or decorative glowing blobs behind text.
- **Don't** nest glass cards inside glass cards inside glass cards.
- **Don't** auto-link non-`http`/`https` URLs.
