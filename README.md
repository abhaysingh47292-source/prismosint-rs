# PrismOSINT-RS — Native Rust Desktop & CLI Suite

Local-first, **silent-by-default** defensive digital-footprint reconnaissance and correlation workstation rewritten in Rust.

## Desktop GUI Path
- **Shipped:** Pure-Rust native desktop GUI (`eframe` / `egui` Obsidian Glass dark theme) — binary `target/release/prismosint-desktop`.
- **Embedded Web UI Fallback:** `prism serve --host 127.0.0.1 --port 8000 --open` serves the compiled Obsidian Glass React/Vite UI (`web_dist/`).
- **Unlocking Tauri v2 later (Fedora):** WebKitGTK dev headers were not installed during the non-interactive build. To enable a Tauri v2 shell later:
  ```bash
  sudo dnf install webkit2gtk4.1-devel javascriptcoregtk4.1-devel libayatana-appindicator-gtk3-devel
  ```

## Quick Launch
- **Desktop Menu:** Search **PrismOSINT** (launcher at `~/.local/share/applications/prismosint.desktop`).
- **Terminal:**
  ```bash
  /home/abhay/antigravity/prismosint-rs/target/release/prismosint-desktop
  # or via CLI:
  /home/abhay/antigravity/prismosint-rs/target/release/prism gui
  ```

## Common CLI Commands
```bash
prism doctor [--check-ollama]
prism modules
prism demo --db demo.db --export-dir ./demo_exports
prism scan --username johndoe --doc ./brief.pptx --exclude noise_alias --dry-run
prism triage --entity ent_1234567890abcdef --state rejected --db prismosint.db
prism export --scan scan_demo_johndoe --format html --out report.html --db demo.db
prism sync-rules --from-file my_rules.json --dry-run
prism serve --host 127.0.0.1 --port 8000 --db demo.db --open
```

## Security & Ethical Boundaries
- Strictly public, passive, and silent-by-default (`LOUD_MODULES` gated behind `--allow-loud`).
- Honest ceiling: public passive tools cannot extract private or unlinked usernames from a phone number alone.
- Breach adapter is a disabled-by-default stub requiring both `PRISMOSINT_BREACH_API_KEY` and `PRISMOSINT_ENABLE_BREACH_API=1`.
- SSRF guard validates DNS resolution and every redirect hop (`http`/`https` only); OOXML parser enforces strict ZIP-bomb caps (`512` entries, `10MB`/entry, `50MB` total, `100:1` ratio) and path-traversal rejection.
- Zero shell execution (`Command::new(bin).args(...)` only); CSV formula neutralization; CSP-locked escaped HTML exports; loopback-only local Ollama (`127.0.0.1:11434`).
