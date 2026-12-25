# PrismOSINT — Product Context (`PRODUCT.md`)

## Product Summary
**PrismOSINT** is a local-first, silent-by-default digital-footprint reconnaissance and correlation workstation for authorized self-auditing, defensive exposure mapping, and academic OSINT research.

## Surface Mode
**Operate** — The user is an analyst completing high-precision investigative tasks: launching bounded scans, triaging verdicts, inspecting raw evidence and `diagnostic_reason` fields, verifying entity graph relationships, reviewing triggered correlation rules, checking tool health, and exporting clean reports.

## Primary Users & Jobs-to-be-Done
- **Security engineers & defenders** auditing their own or an authorized organization's public exposure without noisy alerts or third-party cloud egress.
- **OSINT researchers** replacing 5+ fragmented CLI tools with one normalized SQLite-backed identity graph and strict anti-false-positive verification.

## Core Views (Dashboard)
1. **Launch Scan Panel** — Seed type selector, bounded depth/budget controls, category/tag boolean filter, `Silent-Only` OPSEC lock badge, optional external bridge toggles, and dry-run mode.
2. **Live Investigation Feed** — Observations streamed via WebSocket, grouped by verdict (`confirmed`, `candidate`, `conflicting`, `blocked`, `rate_limited`, `not_found`, `error`, `skipped`), showing exact `diagnostic_reason` and copyable pivots.
3. **Interactive Entity Graph** — Force-directed SVG graph colored deterministically by `EntityType`, verified solid vs. candidate dashed edges, pan/zoom-friendly layout, and clickable evidence side drawer.
4. **Correlation Findings & Timeline** — Triggered YAML rules ranked by severity and confidence with matched evidence links and suggested next pivots.
5. **Doctor & Exports Drawer** — External tool status (`prismosint doctor`), one-click JSON / CSV / HTML / Markdown / GEXF / GraphML / Cypher exports, and opt-in local Ollama brief.

## Product Guardrails
- Always surface honest platform ceilings (never fabricate handles where platforms expose only `Registered`).
- Keep `Silent-Only` locked by default with clear warning styling if unlocked.
- Local-only backend (`127.0.0.1:8000` default) and local-only optional AI (`127.0.0.1:11434`).
- Render all scraped values strictly as escaped text (no raw HTML injection).
