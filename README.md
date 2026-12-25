# PrismOSINT-RS — Sherlock-Simple, Silent-by-Default OSINT Suite in Rust

A fast, **silent-by-default** defensive digital-footprint reconnaissance CLI, Tauri v2 desktop workstation (`Loopstack` UI), pure-Rust `eframe`/`egui` fallback GUI, and Vercel-ready public lookup target.

---

## Sherlock-Simple Terminal Usage

```bash
# Scan just like Sherlock (auto-enables detected silent bridges + native engine + correlations)
prism johndoe

# Multiple handles + instant auto-format export (.html | .json | .csv | .md | .gexf | .graphml | .cypher)
prism johndoe janedoe -o report.html

# Show only confirmed/candidate hits (or --print-all for every verdict)
prism johndoe --print-found
prism johndoe --print-all --no-color

# Dry-run or diagnose exact module selection & bridge argv (zero network calls)
prism johndoe --dry-run
prism johndoe --diagnose

# Multi-seed defensive self-audit (local documents, email, phone, domain)
prism --email johndoe@example.org --phone +919876543210 --region IN --doc ./slides.pptx --exclude noise_alias -o audit.html

# Pick specific bridges or run native engine only
prism johndoe --bridges maigret,sherlock
prism johndoe --no-bridges

# Import & cache a local site ruleset (PrismOSINT, WhatsMyName, or Sherlock JSON format)
prism sync-rules --from-file my_sites.json
# Cached rules at ~/.local/share/prismosint-rs/sites.json are auto-loaded by `prism <USER>`
```

### Install `prism` Globally (Optional)
```bash
cargo install --path apps/prism-cli
# Now run `prism johndoe` from anywhere!
```

---

## Other Commands

```bash
prism doctor [--check-ollama]                                   # Check runtime & installed CLI bridges
prism modules                                                   # Inspect OPSEC loud/API-key flags
prism demo --db demo.db --export-dir ./demo_exports             # 100% offline synthetic demo
prism triage --entity ent_1234567890abcdef --state rejected     # Suppress false-positive pivot globally
prism export --scan <SCAN_ID> --format html --out report.html   # Export any saved scan
prism serve --host 127.0.0.1 --port 8000 --db demo.db --open    # Local Loopstack web UI + REST API
prism serve --file report.html --port 8089 --open               # Pure-Rust single-file HTML viewer
prism gui                                                       # Launch native desktop app
```

---

## Native Desktop & Vercel Targets
- **Tauri v2 Desktop App (Loopstack UI):**
  `/home/abhay/antigravity/prismosint-rs/apps/desktop-tauri/target/release/prismosint-tauri` (also registered in your desktop app menu as **PrismOSINT**).
- **Pure-Rust `eframe`/`egui` Fallback Desktop:**
  `target/release/prismosint-desktop`.
- **Vercel Public Lookup Target:**
  ```bash
  cd deploy/vercel && npx vercel --prod
  ```
  *(Keyless public APIs only: GitHub, Wikipedia, OpenAlex, Crossref, Stack Exchange, Hacker News, Open Library, DEV.to, and passive SHA-256 Gravatar.)*

---

## Security & Ethical Guardrails (Enforced in Code)
- **Authorized use only** (self-audits, explicit permission, defensive research).
- **Silent-by-default (`LOUD_MODULES`):** active alert/SMS/notification modules are skipped unless `--allow-loud` is explicitly passed; `--allow-loud` is never sent to `phonsint` or `user-scanner` by default.
- **Honest platform limits:** public passive tools cannot extract private or unlinked usernames from a phone number alone.
- **Hardening:** DNS-resolved SSRF guard (all redirect hops, `http`/`https` only), `DnsUnresolved` separated from `SsrfBlocked`, zero shell execution (`Command::new` only), OOXML ZIP-bomb caps + path-traversal rejection, CSP-locked escaped HTML exports, CSV formula neutralization, secret redaction, and `127.0.0.1` binding for local servers / Ollama.
- **Opt-in integrations only:** `breach_flag_adapter` stays `skipped` without both `PRISMOSINT_BREACH_API_KEY` and `PRISMOSINT_ENABLE_BREACH_API=1`; `sync-rules` never auto-downloads remote lists.

---

## Testing & Verification (100% Offline)
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
cd apps/web && npm run build
node --check deploy/vercel/api/lookup.js
```

## Push to GitHub
```bash
# Option 1: GitHub CLI (after installing/logging in with `gh auth login`)
gh repo create prismosint-rs --public --source=. --remote=origin --push

# Option 2: Standard git remote
git remote add origin https://github.com/<YOU>/prismosint-rs.git
git push -u origin main
```
*(All local `*.db`, `report.html`, `*_report.html`, `demo_exports/`, and `.env` files are excluded via `.gitignore`.)*
