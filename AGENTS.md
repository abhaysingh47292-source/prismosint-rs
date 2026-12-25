# AGENTS.md — PrismOSINT Architecture & Safety Invariants

This file documents mandatory engineering and security invariants for any AI agent or contributor working inside `prismosint/`.

## Core Invariants (Enforced in Code)
1. **Silent-by-Default OPSEC (`LOUD_MODULES`):** Any module that could send an SMS, email, push notification, or login alert must set `is_loud = True` **and** be listed in `src/prismosint/core/opsec.py::LOUD_MODULES`. The orchestrator refuses execution unless `allow_loud=True` is explicitly provided.
2. **Public, Passive, Pre-Auth Only:** Never add credential stuffing, password cracking, phishing, CAPTCHA bypasses, session/cookie theft, or private-account bypasses. Report platform ceilings honestly.
3. **License Hygiene (MIT):** Never copy-paste GPL-3.0 code (such as `holehe`). External CLI tools live strictly in `src/prismosint/bridges/` via `shutil.which` + allowlisted `list[str]` argv (`shell=False`, sandboxed temp dir, hard timeout).
4. **SSRF & Redirect Protection:** All outbound HTTP requests must go through `SafeHttpClient` (`ctx.fetch()`), which validates `http`/`https` schemes, resolves DNS, and rejects loopback/RFC1918/link-local/metadata IPs on the initial request **and every redirect hop**.
5. **XSS & Formula-Injection Safety:** Escape all scraped text with `escape_html_text()` in HTML exports, render via JSX text nodes only in React, allow clickable links only for `http`/`https`, and neutralize CSV cells starting with `=`, `+`, `-`, `@`.
6. **Secret Redaction:** Pass untrusted errors and debug dumps through `redact_secrets()`. Never log raw API keys, bearer tokens, or proxy passwords.
7. **Local-First Privacy:** FastAPI defaults strictly to `127.0.0.1:8000`; optional AI triage connects strictly to `http://127.0.0.1:11434` (Ollama) unless explicitly overridden.
8. **Offline-First CI & Python 3.13–3.15 Safety:** Zero network calls on import, `--help`, `prismosint doctor`, or `pytest`. Avoid deprecated stdlib modules (`cgi`, `imghdr`, `distutils`).

## Verification Commands
```bash
.venv/bin/ruff check src tests
.venv/bin/ruff format --check src tests
.venv/bin/pytest -v
.venv/bin/prismosint doctor
.venv/bin/prismosint demo --db /tmp/demo.db
cd apps/web && npm run build
```

## Frozen Contract Rule
Changes to `src/prismosint/core/models.py`, `contracts.py`, or `opsec.py` require updating `docs/SCHEMAS.md` and running the full offline `pytest` suite.
