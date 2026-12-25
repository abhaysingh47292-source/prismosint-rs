mod demo;

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{bail, Context, Result};
use axum::{
    extract::{Path as AxumPath, Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse},
    routing::{get, patch, post},
    Json, Router,
};
use clap::{Parser, Subcommand};
use prism_bridges::{default_bridge_modules, find_binary, run_doctor, select_bridge_modules};
use prism_core::{
    sanitize_display_path, CorrelationFinding, Entity, EntityType, ModuleContract, Observation,
    SafeHttpClient, ScanConfig, ScanOrchestrator, ScanStore, TriageState, Verdict, LOUD_MODULES,
};
use prism_export::{
    export_csv, export_cypher, export_gexf, export_graphml, export_html, export_json,
    export_markdown, OllamaSummarizer,
};
use prism_modules::{
    default_native_modules, import_rules_from_file, load_default_site_rules, UsernameCheckerModule,
};
use serde::Deserialize;
use tower_http::services::ServeDir;

const KNOWN_SUBCOMMANDS: &[&str] = &[
    "doctor",
    "modules",
    "demo",
    "scan",
    "triage",
    "export",
    "sync-rules",
    "serve",
    "gui",
    "help",
];

#[derive(Parser)]
#[command(
    name = "prism",
    version,
    about = "PrismOSINT — Sherlock-simple, silent-by-default digital-footprint OSINT CLI in Rust",
    after_help = "SHORTHAND EXAMPLES (just like sherlock):\n  \
        prism johndoe                          Run native engine + detected silent bridges\n  \
        prism johndoe janedoe -o report.html   Scan multiple handles and auto-export HTML\n  \
        prism johndoe --print-found            Show only confirmed/candidate hits\n  \
        prism johndoe --no-bridges --dry-run   Preview plan with zero network/bridge calls\n  \
        prism johndoe --rules my_sites.json    Use imported WMN/Sherlock/PrismOSINT ruleset\n  \
        prism --email a@example.org -o out.md  Seed directly by email/phone/domain/doc"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Inspect runtime, optional CLI bridges, and optional local Ollama status
    Doctor {
        #[arg(long)]
        check_ollama: bool,
        #[arg(long)]
        json: bool,
    },
    /// List registered native and bridge modules with OPSEC flags
    Modules {
        #[arg(long, default_value_t = true)]
        bridges: bool,
    },
    /// Run a 100% offline synthetic multi-seed demo scan
    Demo {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        export_dir: Option<PathBuf>,
    },
    /// Run a bounded, silent-by-default scan (also invoked automatically by `prism <USERNAME>`)
    Scan {
        /// One or more usernames to scan (e.g. `prism johndoe janedoe`)
        #[arg(value_name = "USERNAMES")]
        usernames: Vec<String>,
        #[arg(long, short = 'u')]
        username: Vec<String>,
        #[arg(long, short = 'e')]
        email: Vec<String>,
        #[arg(long, short = 'p')]
        phone: Vec<String>,
        #[arg(long)]
        name: Vec<String>,
        #[arg(long)]
        domain: Vec<String>,
        #[arg(long)]
        place: Vec<String>,
        #[arg(long)]
        doc: Vec<PathBuf>,
        #[arg(long)]
        image: Vec<PathBuf>,
        /// Optional custom JSON ruleset (PrismOSINT, WhatsMyName, or Sherlock format)
        #[arg(long)]
        rules: Option<PathBuf>,
        #[arg(long = "cross-depth", alias = "max-depth", default_value_t = 2)]
        max_depth: u32,
        #[arg(long, default_value_t = 50)]
        max_pivots: usize,
        #[arg(long, default_value_t = 180.0)]
        bridge_timeout: f64,
        #[arg(long, alias = "timeout", default_value_t = 15.0)]
        per_site_timeout: f64,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long)]
        exclude: Vec<String>,
        #[arg(long)]
        exclude_file: Option<PathBuf>,
        /// Enable optional installed CLI bridges (bare `--bridges` = all, or `--bridges phonsint,user-scanner`)
        #[arg(long, num_args = 0..=1, default_missing_value = "all", value_delimiter = ',')]
        bridges: Option<Vec<String>>,
        /// Disable external CLI bridges even in shorthand `prism <USER>` mode
        #[arg(long)]
        no_bridges: bool,
        /// Auto-export report based on file extension (.html|.json|.csv|.md|.gexf|.graphml|.cypher)
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
        /// Print only confirmed and candidate hits (default clean output)
        #[arg(long)]
        print_found: bool,
        /// Print every observation including not_found and skipped rows
        #[arg(long)]
        print_all: bool,
        /// Disable ANSI colors in terminal output
        #[arg(long)]
        no_color: bool,
        /// Emit final scan result as machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Explain module selection and exact bridge argv without running network calls
        #[arg(long)]
        diagnose: bool,
        /// Do not persist scan data to disk (use in-memory SQLite)
        #[arg(long)]
        no_db: bool,
        #[arg(long)]
        allow_loud: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, short = 'r', default_value = "US")]
        region: String,
        #[arg(long, default_value = "prismosint.db")]
        db: PathBuf,
    },
    /// Persist triage decision (accepted|rejected|pinned|unreviewed) for an entity ID
    Triage {
        #[arg(long)]
        entity: String,
        #[arg(long)]
        state: String,
        #[arg(long, default_value = "prismosint.db")]
        db: PathBuf,
    },
    /// Export a persisted scan to json|csv|html|md|gexf|graphml|cypher
    Export {
        #[arg(long)]
        scan: String,
        #[arg(long)]
        format: String,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value = "prismosint.db")]
        db: PathBuf,
    },
    /// Validate and import local site rules (remote fetch blocked without --confirm-fetch)
    SyncRules {
        #[arg(long)]
        from_file: Option<PathBuf>,
        #[arg(long)]
        fetch_url: Option<String>,
        #[arg(long)]
        confirm_fetch: bool,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
    },
    /// Pure-Rust local API + Loopstack web UI server (or one-off HTML viewer via --file)
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8000)]
        port: u16,
        #[arg(long, default_value = "prismosint.db")]
        db: PathBuf,
        #[arg(long)]
        web_dist: Option<PathBuf>,
        /// Serve a single local HTML report on 127.0.0.1 (pure Rust, no Python HTTP server)
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long)]
        open: bool,
    },
    /// Launch the native clickable PrismOSINT Desktop GUI binary
    Gui,
}

/// Maps Sherlock-style shorthand (`prism johndoe [flags]`) onto `prism scan johndoe [flags]`,
/// leaving explicit subcommands, help, and version flags untouched.
fn normalize_cli_args(args: Vec<String>) -> Vec<String> {
    let Some(first) = args.get(1) else {
        return args;
    };
    if matches!(first.as_str(), "-h" | "--help" | "-V" | "--version") {
        return args;
    }
    if KNOWN_SUBCOMMANDS.contains(&first.as_str()) {
        return args;
    }
    let mut rewritten = Vec::with_capacity(args.len() + 1);
    rewritten.push(args[0].clone());
    rewritten.push("scan".to_string());
    rewritten.extend(args.into_iter().skip(1));
    rewritten
}

fn default_rules_cache_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|h| {
        PathBuf::from(h)
            .join(".local")
            .join("share")
            .join("prismosint-rs")
            .join("sites.json")
    })
}

fn infer_export_format(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" | "htm" => "html",
        "csv" => "csv",
        "md" | "markdown" => "md",
        "gexf" => "gexf",
        "graphml" => "graphml",
        "cypher" | "cql" => "cypher",
        _ => "json",
    }
}

fn render_export(store: &ScanStore, scan_id: &str, format: &str) -> Result<String> {
    match format.to_ascii_lowercase().as_str() {
        "json" => Ok(export_json(store, scan_id)?),
        "csv" => Ok(export_csv(store, scan_id)?),
        "html" => Ok(export_html(store, scan_id)?),
        "md" | "markdown" => Ok(export_markdown(store, scan_id)?),
        "gexf" => Ok(export_gexf(store, scan_id)?),
        "graphml" => Ok(export_graphml(store, scan_id)?),
        "cypher" => Ok(export_cypher(store, scan_id)?),
        other => bail!("Unsupported export format '{other}'."),
    }
}

fn format_observation_line(
    obs: &Observation,
    use_color: bool,
    print_found_only: bool,
    print_all: bool,
) -> Option<String> {
    if !print_all {
        if print_found_only {
            if !matches!(obs.verdict, Verdict::Confirmed | Verdict::Candidate) {
                return None;
            }
        } else if matches!(obs.verdict, Verdict::NotFound) {
            return None;
        }
    }

    let (glyph, code) = match obs.verdict {
        Verdict::Confirmed => ("[+]", "32"),
        Verdict::Candidate => ("[?]", "33"),
        Verdict::Conflicting => ("[!]", "35"),
        Verdict::Blocked => ("[!]", "31"),
        Verdict::Error => ("[!]", "31"),
        Verdict::RateLimited => ("[~]", "36"),
        Verdict::Skipped => ("[-]", "90"),
        Verdict::NotFound => ("[-]", "90"),
    };
    let val = sanitize_display_path(&obs.value);
    let reason = sanitize_display_path(&obs.diagnostic_reason);
    let badge = if use_color {
        format!("\x1b[1;{code}m{glyph}\x1b[0m")
    } else {
        glyph.to_string()
    };
    Some(format!(
        "{badge} {:<11} {:<12} {}  ({})",
        obs.verdict.as_str(),
        obs.source_tool,
        val,
        reason
    ))
}

fn format_correlation_line(corr: &CorrelationFinding, use_color: bool) -> String {
    let badge = if use_color {
        "\x1b[1;92m[*]\x1b[0m"
    } else {
        "[*]"
    };
    format!(
        "{badge} CORR [{}] {} ({:.0}%) — {}",
        corr.severity,
        corr.title,
        corr.confidence_score * 100.0,
        corr.description
    )
}

#[derive(Clone)]
struct AppState {
    store: ScanStore,
}

#[derive(Deserialize)]
struct StartScanBody {
    #[serde(default)]
    seed_type: Option<String>,
    #[serde(default)]
    seed_value: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    phone: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    doc_path: Option<String>,
    #[serde(default)]
    excludes: Vec<String>,
    #[serde(default = "default_depth")]
    max_depth: u32,
    #[serde(default = "default_bridge_timeout")]
    bridge_timeout: f64,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    allow_loud: bool,
    #[serde(default)]
    include_bridges: bool,
    #[serde(default)]
    bridges: Vec<String>,
}
fn default_depth() -> u32 {
    2
}
fn default_bridge_timeout() -> f64 {
    180.0
}

#[derive(Deserialize)]
struct TriageBody {
    state: String,
}

#[derive(Deserialize)]
struct UploadBody {
    filename: String,
    content_base64: String,
}

#[derive(Deserialize)]
struct BriefQuery {
    #[serde(default = "default_model")]
    model: String,
}
fn default_model() -> String {
    "qwen2.5:1.5b".to_string()
}

fn find_web_dist(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(p) = explicit {
        return p;
    }
    for candidate in [PathBuf::from("apps/web/dist"), PathBuf::from("web_dist")] {
        if candidate.is_dir() {
            return candidate;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(root) = exe.parent().and_then(Path::parent).and_then(Path::parent) {
            for rel in ["apps/web/dist", "web_dist"] {
                let candidate = root.join(rel);
                if candidate.is_dir() {
                    return candidate;
                }
            }
        }
    }
    PathBuf::from("web_dist")
}

fn render_verdict_summary(counts: &std::collections::BTreeMap<String, usize>) -> String {
    if counts.is_empty() {
        return "none".to_string();
    }
    counts
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn build_server_router(state: AppState, dist: PathBuf) -> Router {
    Router::new()
        .route(
            "/api/health",
            get(|| async {
                Json(serde_json::json!({
                    "status": "ok",
                    "service": "prismosint-rs",
                    "bind_default": "127.0.0.1",
                    "loud_modules": LOUD_MODULES.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
                }))
            }),
        )
        .route(
            "/api/doctor",
            get(|| async { Json(serde_json::json!({ "checks": run_doctor(false) })) }),
        )
        .route(
            "/api/scans",
            get(|State(st): State<AppState>| async move {
                let scans = st.store.list_scans(50).unwrap_or_default();
                Json(serde_json::json!({ "scans": scans }))
            }),
        )
        .route("/api/scan", post(start_scan_handler))
        .route("/api/scans", post(start_scan_handler))
        .route(
            "/api/scans/{scan_id}",
            get(
                |State(st): State<AppState>, AxumPath(sid): AxumPath<String>| async move {
                    match st.store.get_scan_summary(&sid) {
                        Ok(Some(summary)) => (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "summary": summary,
                                "entities": st.store.get_entities(&sid).unwrap_or_default(),
                                "observations": st.store.get_observations(&sid).unwrap_or_default(),
                                "edges": st.store.get_edges(&sid).unwrap_or_default(),
                                "correlations": st.store.get_correlations(&sid).unwrap_or_default(),
                            })),
                        )
                            .into_response(),
                        _ => (
                            StatusCode::NOT_FOUND,
                            Json(serde_json::json!({ "detail": "scan not found" })),
                        )
                            .into_response(),
                    }
                },
            ),
        )
        .route(
            "/api/entities/{entity_id}/triage",
            patch(
                |State(st): State<AppState>,
                 AxumPath(eid): AxumPath<String>,
                 Json(body): Json<TriageBody>| async move {
                    match TriageState::from_str(&body.state) {
                        Ok(parsed) => match st.store.set_triage_state(&eid, parsed) {
                            Ok(rows) => (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "entity_id": eid,
                                    "state": parsed.as_str(),
                                    "updated": rows,
                                })),
                            )
                                .into_response(),
                            Err(e) => (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({ "detail": e.to_string() })),
                            )
                                .into_response(),
                        },
                        Err(e) => (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "detail": e.to_string() })),
                        )
                            .into_response(),
                    }
                },
            ),
        )
        .route("/api/upload", post(upload_handler))
        .route("/api/export/{scan_id}/{fmt}", get(export_handler))
        .route("/api/scans/{scan_id}/export/{fmt}", get(export_handler))
        .route(
            "/api/ollama-summary",
            post(
                |State(st): State<AppState>,
                 Query(q): Query<BriefQuery>,
                 Json(body): Json<serde_json::Value>| async move {
                    let sid = body
                        .get("scan_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let ol = OllamaSummarizer {
                        model: q.model,
                        ..Default::default()
                    };
                    Json(ol.summarize_scan(&st.store, &sid).await)
                },
            ),
        )
        .route(
            "/api/scans/{scan_id}/brief",
            post(
                |State(st): State<AppState>,
                 AxumPath(sid): AxumPath<String>,
                 Query(q): Query<BriefQuery>| async move {
                    let ol = OllamaSummarizer {
                        model: q.model,
                        ..Default::default()
                    };
                    Json(ol.summarize_scan(&st.store, &sid).await)
                },
            ),
        )
        .fallback_service(ServeDir::new(dist))
        .with_state(state)
}

async fn start_scan_handler(
    State(st): State<AppState>,
    Json(body): Json<StartScanBody>,
) -> impl IntoResponse {
    let mut seeds = Vec::new();
    if let (Some(t), Some(v)) = (&body.seed_type, &body.seed_value) {
        if !v.trim().is_empty() {
            let et = EntityType::from_str(t).unwrap_or(EntityType::Username);
            seeds.push(Entity::new(et, v.trim(), 0));
        }
    }
    if let Some(u) = body.username.as_deref().filter(|s| !s.trim().is_empty()) {
        seeds.push(Entity::new(EntityType::Username, u.trim(), 0));
    }
    if let Some(e) = body.email.as_deref().filter(|s| !s.trim().is_empty()) {
        seeds.push(Entity::new(EntityType::Email, e.trim(), 0));
    }
    if let Some(p) = body.phone.as_deref().filter(|s| !s.trim().is_empty()) {
        seeds.push(Entity::new(EntityType::Phone, p.trim(), 0));
    }
    if let Some(n) = body.name.as_deref().filter(|s| !s.trim().is_empty()) {
        seeds.push(Entity::new(EntityType::FullName, n.trim(), 0));
    }
    if let Some(d) = body.domain.as_deref().filter(|s| !s.trim().is_empty()) {
        seeds.push(Entity::new(EntityType::Domain, d.trim(), 0));
    }
    if let Some(dp) = body.doc_path.as_deref().filter(|s| !s.trim().is_empty()) {
        seeds.push(Entity::new(EntityType::Document, dp.trim(), 0));
    }
    if seeds.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "detail": "at least one seed required" })),
        )
            .into_response();
    }

    let mut cfg = ScanConfig::new(seeds);
    cfg.max_depth = body.max_depth;
    cfg.bridge_timeout_seconds = body.bridge_timeout.clamp(10.0, 600.0);
    cfg.dry_run = body.dry_run;
    cfg.allow_loud = body.allow_loud;
    if let Some(r) = body.region {
        cfg.default_phone_region = r.to_ascii_uppercase();
    }
    for ex in body.excludes {
        if !ex.trim().is_empty() {
            cfg.excludes.insert(ex.trim().to_string());
        }
    }
    let sid = cfg.scan_id.clone();
    let allow_loud = cfg.allow_loud;
    let mut mods = default_native_modules();
    if !body.bridges.is_empty() {
        mods.extend(select_bridge_modules(&body.bridges));
    } else if body.include_bridges {
        mods.extend(default_bridge_modules());
    }
    let client = SafeHttpClient::new(cfg.timeout_seconds, cfg.per_host_rps, None).ok();
    if let Ok(orch) = ScanOrchestrator::new(mods, st.store.clone(), client) {
        tokio::spawn(async move {
            let _ = orch.run(cfg, false).await;
        });
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "scan_id": sid, "status": "running", "allow_loud": allow_loud })),
    )
        .into_response()
}

async fn export_handler(
    State(st): State<AppState>,
    AxumPath((sid, fmt)): AxumPath<(String, String)>,
) -> impl IntoResponse {
    match render_export(&st.store, &sid, &fmt) {
        Ok(text) => (StatusCode::OK, text).into_response(),
        Err(e) => (StatusCode::NOT_FOUND, e.to_string()).into_response(),
    }
}

async fn upload_handler(Json(body): Json<UploadBody>) -> impl IntoResponse {
    let safe_name = Path::new(&body.filename)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    let allowed = matches!(
        Path::new(&safe_name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str(),
        "pdf" | "pptx" | "docx" | "png" | "jpg" | "jpeg" | "webp" | "gif"
    );
    if safe_name.is_empty() || !allowed || body.content_base64.len() > 35_000_000 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "detail": "invalid filename, extension, or size cap exceeded" })),
        )
            .into_response();
    }
    let dir = std::env::temp_dir().join("prismosint_uploads");
    let _ = std::fs::create_dir_all(&dir);
    let dest = dir.join(&safe_name);
    let Some(bytes) = decode_base64_simple(&body.content_base64) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "detail": "invalid base64 payload" })),
        )
            .into_response();
    };
    if std::fs::write(&dest, bytes).is_err() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "detail": "failed to store upload" })),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "path": dest.display().to_string(), "filename": safe_name })),
    )
        .into_response()
}

fn decode_base64_simple(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return None;
    }
    let lut = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    for chunk in clean.as_chunks::<4>().0 {
        let a = lut(chunk[0])?;
        let b = lut(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = lut(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = lut(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

fn build_single_file_router(html_content: String) -> Router {
    Router::new().fallback(get(move || {
        let content = html_content.clone();
        async move {
            (
                [(
                    header::CONTENT_SECURITY_POLICY,
                    "default-src 'none'; style-src 'unsafe-inline'; img-src 'none';",
                )],
                Html(content),
            )
        }
    }))
}

#[tokio::main]
async fn main() -> Result<()> {
    let raw_args: Vec<String> = std::env::args().collect();
    let cli = Cli::parse_from(normalize_cli_args(raw_args));

    match cli.command {
        Commands::Doctor { check_ollama, json } => {
            let checks = run_doctor(check_ollama);
            if json {
                println!("{}", serde_json::to_string_pretty(&checks)?);
            } else {
                println!("PrismOSINT-RS Doctor");
                println!(
                    "{:<16} {:<12} {:<18} Detail",
                    "Component", "Category", "Status"
                );
                for c in checks {
                    println!(
                        "{:<16} {:<12} {:<18} {}",
                        c.name, c.category, c.status, c.detail
                    );
                }
            }
        }
        Commands::Modules { bridges } => {
            let mut mods: Vec<Arc<dyn ModuleContract>> = default_native_modules();
            if bridges {
                mods.extend(default_bridge_modules());
            }
            println!("{:<22} {:<10} {:<10} Inputs", "Name", "OPSEC", "API Key");
            for m in mods {
                let opsec = if m.is_loud() || LOUD_MODULES.iter().any(|(n, _)| *n == m.name()) {
                    "LOUD"
                } else {
                    "silent"
                };
                let key = if m.requires_api_key() {
                    "opt-in"
                } else {
                    "none"
                };
                let inputs = m
                    .input_types()
                    .iter()
                    .map(|t| t.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                println!("{:<22} {:<10} {:<10} {}", m.name(), opsec, key, inputs);
            }
        }
        Commands::Demo { db, export_dir } => {
            let (summary, _store) =
                demo::run_demo_case(db.as_deref(), export_dir.as_deref()).await?;
            println!("Offline Demo Scan: {}", summary.scan_id);
            println!(
                "Entities: {} | Observations: {} | Edges: {} | Correlations: {}",
                summary.entity_count,
                summary.observation_count,
                summary.edge_count,
                summary.correlation_count
            );
            println!(
                "Verdicts: {}",
                render_verdict_summary(&summary.counts_by_verdict)
            );
            if !summary.skipped_loud_modules.is_empty() {
                println!(
                    "Skipped LOUD_MODULES: {}",
                    summary.skipped_loud_modules.join(", ")
                );
            }
        }
        Commands::Scan {
            usernames,
            username,
            email,
            phone,
            name,
            domain,
            place,
            doc,
            image,
            rules,
            max_depth,
            max_pivots,
            bridge_timeout,
            per_site_timeout,
            filter,
            exclude,
            exclude_file,
            bridges,
            no_bridges,
            output,
            print_found,
            print_all,
            no_color,
            json,
            diagnose,
            no_db,
            allow_loud,
            dry_run,
            region,
            db,
        } => {
            let used_shorthand = !usernames.is_empty();
            let mut seeds = Vec::new();
            for v in usernames.into_iter().chain(username.into_iter()) {
                seeds.push(Entity::new(EntityType::Username, v, 0));
            }
            for v in email {
                seeds.push(Entity::new(EntityType::Email, v, 0));
            }
            for v in phone {
                seeds.push(Entity::new(EntityType::Phone, v, 0));
            }
            for v in name {
                seeds.push(Entity::new(EntityType::FullName, v, 0));
            }
            for v in domain {
                seeds.push(Entity::new(EntityType::Domain, v, 0));
            }
            for v in place {
                seeds.push(Entity::new(EntityType::GeoPlace, v, 0));
            }
            for p in doc {
                seeds.push(Entity::new(
                    EntityType::Document,
                    p.display().to_string(),
                    0,
                ));
            }
            for p in image {
                seeds.push(Entity::new(
                    EntityType::Document,
                    p.display().to_string(),
                    0,
                ));
            }
            if seeds.is_empty() {
                bail!("Provide a username (`prism johndoe`) or seed flag (--email, --phone, --name, --domain, --place, --doc, --image).");
            }

            let mut cfg = ScanConfig::new(seeds.clone());
            cfg.max_depth = max_depth;
            cfg.max_pivots = max_pivots;
            cfg.bridge_timeout_seconds = bridge_timeout.max(10.0);
            cfg.per_site_timeout_seconds = per_site_timeout.clamp(5.0, 60.0);
            cfg.category_filter = filter;
            cfg.allow_loud = allow_loud;
            cfg.dry_run = dry_run;
            cfg.default_phone_region = region.to_ascii_uppercase();
            for ex in exclude {
                cfg.excludes.insert(ex);
            }
            if let Some(exf) = exclude_file {
                let text = std::fs::read_to_string(&exf)
                    .with_context(|| format!("failed reading exclude file '{}'", exf.display()))?;
                for line in text.lines() {
                    let clean = line.trim();
                    if !clean.is_empty() && !clean.starts_with('#') {
                        cfg.excludes.insert(clean.to_string());
                    }
                }
            }

            // Load explicit --rules or cached local ruleset if present (never auto-downloads).
            let cached_path = default_rules_cache_path().filter(|p| p.is_file());
            let active_rules_path = rules.or(cached_path);
            let mut mods: Vec<Arc<dyn ModuleContract>> = default_native_modules()
                .into_iter()
                .filter(|m| m.name() != "username_checker")
                .collect();
            if let Some(rp) = active_rules_path.as_ref() {
                let rs = import_rules_from_file(rp, true, None)?;
                cfg.has_custom_rules = true;
                mods.insert(
                    0,
                    Arc::new(UsernameCheckerModule::with_rules(rs.sites, false)),
                );
            } else {
                let rs = load_default_site_rules()?;
                mods.insert(
                    0,
                    Arc::new(UsernameCheckerModule::with_rules(rs.sites, false)),
                );
            }

            // In Sherlock shorthand (`prism johndoe`), auto-enable detected silent bridges
            // unless the user explicitly passed `--no-bridges` or `--bridges <list>`.
            let selected_bridges: Option<Vec<String>> = if no_bridges {
                None
            } else if bridges.is_some() {
                bridges
            } else if used_shorthand && !dry_run {
                let detected: Vec<String> = ["maigret", "user-scanner", "sherlock", "phonsint"]
                    .into_iter()
                    .filter(|b| find_binary(b).is_some())
                    .map(str::to_string)
                    .collect();
                (!detected.is_empty()).then_some(detected)
            } else {
                None
            };
            if let Some(ref selected) = selected_bridges {
                mods.extend(select_bridge_modules(selected));
            }

            if diagnose {
                let ctx = prism_core::ScanContext::new(cfg.clone(), None, None);
                for seed in &seeds {
                    println!("=== Diagnose: {} ({}) ===", seed.value, seed.entity_type);
                    for m in &mods {
                        if !m.input_types().contains(&seed.entity_type) {
                            continue;
                        }
                        let report = m.diagnose(seed, &ctx).await;
                        println!(
                            "  [{}] verdict={} {}",
                            report.module, report.verdict, report.notes
                        );
                        if let Some(ex) = report.raw_excerpt {
                            println!("    argv: {ex}");
                        }
                    }
                }
                return Ok(());
            }

            let use_color = !no_color
                && !json
                && std::env::var_os("NO_COLOR").is_none()
                && std::io::stdout().is_terminal();

            if !json {
                let seed_list = seeds
                    .iter()
                    .map(|s| s.value.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                let bridge_label = selected_bridges
                    .as_ref()
                    .map(|b| b.join(", "))
                    .unwrap_or_else(|| "none (native only)".to_string());
                let opsec_label = if allow_loud {
                    "LOUD ENABLED (--allow-loud)"
                } else {
                    "Silent-Only (LOUD_MODULES locked)"
                };
                println!(
                    "[*] PrismOSINT v{} — {opsec_label}",
                    env!("CARGO_PKG_VERSION")
                );
                println!("[*] Seeds: {seed_list} | Bridges: {bridge_label}");
                if let Some(rp) = active_rules_path.as_ref() {
                    println!("[*] Custom rules: {}", rp.display());
                }
            }

            let store = if no_db {
                ScanStore::open_in_memory()?
            } else {
                ScanStore::open(&db)?
            };
            let client = SafeHttpClient::new(cfg.timeout_seconds, cfg.per_host_rps, None)?;
            let orch = ScanOrchestrator::new(mods, store.clone(), Some(client))?;

            let mut rx = orch.subscribe();
            let printer = if json {
                None
            } else {
                Some(tokio::spawn(async move {
                    while let Ok(evt) = rx.recv().await {
                        match evt.event.as_str() {
                            "observation" => {
                                if let Ok(obs) = serde_json::from_value::<Observation>(evt.data) {
                                    if let Some(line) = format_observation_line(
                                        &obs,
                                        use_color,
                                        print_found,
                                        print_all,
                                    ) {
                                        println!("{line}");
                                    }
                                }
                            }
                            "correlation" => {
                                if let Ok(corr) =
                                    serde_json::from_value::<CorrelationFinding>(evt.data)
                                {
                                    println!("{}", format_correlation_line(&corr, use_color));
                                }
                            }
                            _ => {}
                        }
                    }
                }))
            };

            let started = Instant::now();
            let summary = orch.run(cfg, false).await?;
            let elapsed = started.elapsed().as_secs_f64();
            drop(orch);
            if let Some(handle) = printer {
                let _ = handle.await;
            }

            if let Some(out_path) = output.as_ref() {
                let fmt = infer_export_format(out_path);
                let content = render_export(&store, &summary.scan_id, fmt)?;
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                std::fs::write(out_path, &content)?;
                if !json {
                    println!(
                        "[*] Exported {fmt} report: {} ({} bytes)",
                        out_path.display(),
                        content.len()
                    );
                }
            }

            if json {
                println!("{}", export_json(&store, &summary.scan_id)?);
            } else {
                println!(
                    "[*] Scan {} finished in {elapsed:.2}s — Entities: {} | Observations: {} | Edges: {} | Correlations: {}",
                    summary.scan_id,
                    summary.entity_count,
                    summary.observation_count,
                    summary.edge_count,
                    summary.correlation_count
                );
                println!(
                    "[*] Verdicts: {}",
                    render_verdict_summary(&summary.counts_by_verdict)
                );
                if !summary.skipped_loud_modules.is_empty() {
                    println!(
                        "[*] Skipped LOUD_MODULES: {}",
                        summary.skipped_loud_modules.join(", ")
                    );
                }
                if !no_db {
                    println!("[*] Saved DB: {}", db.display());
                }
            }
        }
        Commands::Triage { entity, state, db } => {
            let parsed = TriageState::from_str(&state)?;
            let store = ScanStore::open(&db)?;
            let updated = store.set_triage_state(&entity, parsed)?;
            println!(
                "Updated triage state for '{entity}' -> {parsed} ({updated} row(s) updated; persisted globally)."
            );
        }
        Commands::Export {
            scan,
            format,
            out,
            db,
        } => {
            let store = ScanStore::open(&db)?;
            let content = render_export(&store, &scan, &format)?;
            if let Some(path) = out {
                std::fs::write(&path, &content)?;
                println!("Wrote {} ({} bytes).", path.display(), content.len());
            } else {
                println!("{content}");
            }
        }
        Commands::SyncRules {
            from_file,
            fetch_url,
            confirm_fetch,
            output,
            dry_run,
        } => {
            let dest = output.or_else(default_rules_cache_path);
            if let Some(path) = from_file {
                let rs = import_rules_from_file(&path, dry_run, dest.as_deref())?;
                println!(
                    "Validated {} rule(s) from {}.",
                    rs.sites.len(),
                    path.display()
                );
                if !dry_run {
                    if let Some(saved) = dest {
                        println!(
                            "Cached validated rules at {} (auto-loaded by `prism <USER>`).",
                            saved.display()
                        );
                    }
                }
            } else if fetch_url.is_some() {
                if !confirm_fetch {
                    eprintln!(
                        "Refusing remote rule download without explicit --confirm-fetch flag."
                    );
                    std::process::exit(2);
                }
                let url = fetch_url.unwrap();
                let client = SafeHttpClient::new(10.0, 1.0, None)?;
                let rs = prism_modules::fetch_and_validate_rules(&url, &client, true).await?;
                if !dry_run {
                    if let Some(saved) = dest {
                        if let Some(parent) = saved.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        std::fs::write(&saved, serde_json::to_string_pretty(&rs)?)?;
                        println!("Cached validated rules at {}.", saved.display());
                    }
                }
                println!("Validated {} rule(s) from {url}.", rs.sites.len());
            } else {
                eprintln!("Specify --from-file <path> or --fetch-url <url> --confirm-fetch.");
                std::process::exit(2);
            }
        }
        Commands::Serve {
            host,
            port,
            db,
            web_dist,
            file,
            open,
        } => {
            let addr: SocketAddr = format!("{host}:{port}")
                .parse()
                .with_context(|| format!("invalid bind address '{host}:{port}'"))?;
            let listener = match tokio::net::TcpListener::bind(addr).await {
                Ok(l) => l,
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    eprintln!(
                        "Port {port} on {host} is already in use. Retry with --port <other>."
                    );
                    std::process::exit(1);
                }
                Err(e) => return Err(e.into()),
            };

            let app = if let Some(report_path) = file {
                let html = std::fs::read_to_string(&report_path).with_context(|| {
                    format!("failed reading HTML report '{}'", report_path.display())
                })?;
                println!(
                    "PrismOSINT-RS viewing report '{}' at http://{host}:{port}",
                    report_path.display()
                );
                build_single_file_router(html)
            } else {
                let store = ScanStore::open(&db)?;
                let dist = find_web_dist(web_dist);
                println!("PrismOSINT-RS listening at http://{host}:{port}");
                build_server_router(AppState { store }, dist)
            };

            if open {
                if let Some(xdg) = find_binary("xdg-open") {
                    let _ = std::process::Command::new(xdg)
                        .arg(format!("http://{host}:{port}"))
                        .spawn();
                }
            }
            axum::serve(listener, app).await?;
        }
        Commands::Gui => {
            let exe_sibling = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join("prismosint-desktop")));
            let target = exe_sibling
                .filter(|p| p.is_file())
                .or_else(|| find_binary("prismosint-desktop"));
            match target {
                Some(bin) => {
                    std::process::Command::new(bin).spawn()?;
                }
                None => bail!("prismosint-desktop binary not found next to prism or on PATH."),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shorthand_normalize_cli_args() {
        let bare = normalize_cli_args(vec!["prism".into(), "johndoe".into()]);
        assert_eq!(bare, vec!["prism", "scan", "johndoe"]);

        let multi = normalize_cli_args(vec![
            "prism".into(),
            "johndoe".into(),
            "janedoe".into(),
            "-o".into(),
            "out.html".into(),
        ]);
        assert_eq!(
            multi,
            vec!["prism", "scan", "johndoe", "janedoe", "-o", "out.html"]
        );

        let sub = normalize_cli_args(vec!["prism".into(), "doctor".into()]);
        assert_eq!(sub, vec!["prism", "doctor"]);

        let help = normalize_cli_args(vec!["prism".into(), "--help".into()]);
        assert_eq!(help, vec!["prism", "--help"]);
    }

    #[test]
    fn test_shorthand_parses_with_sherlock_flags() {
        let parsed = Cli::try_parse_from(normalize_cli_args(vec![
            "prism".into(),
            "johndoe".into(),
            "--print-found".into(),
            "--no-bridges".into(),
            "--dry-run".into(),
            "-o".into(),
            "report.html".into(),
        ]))
        .unwrap();
        if let Commands::Scan {
            usernames,
            print_found,
            no_bridges,
            dry_run,
            output,
            ..
        } = parsed.command
        {
            assert_eq!(usernames, vec!["johndoe"]);
            assert!(print_found);
            assert!(no_bridges);
            assert!(dry_run);
            assert_eq!(output, Some(PathBuf::from("report.html")));
        } else {
            panic!("expected scan");
        }
    }

    #[test]
    fn test_infer_export_format_and_observation_line() {
        assert_eq!(infer_export_format(Path::new("r.html")), "html");
        assert_eq!(infer_export_format(Path::new("r.csv")), "csv");
        assert_eq!(infer_export_format(Path::new("r.md")), "md");
        assert_eq!(infer_export_format(Path::new("r.gexf")), "gexf");
        assert_eq!(infer_export_format(Path::new("r.graphml")), "graphml");
        assert_eq!(infer_export_format(Path::new("r.cypher")), "cypher");
        assert_eq!(infer_export_format(Path::new("r.unknown")), "json");

        let obs = Observation::new(
            "s",
            "username_checker",
            "e",
            EntityType::Url,
            "https://gitcode.example/johndoe",
            Verdict::Confirmed,
            0.9,
            "dual-state ok",
        );
        let plain = format_observation_line(&obs, false, true, false).unwrap();
        assert!(plain.starts_with("[+] confirmed"));
        assert!(!plain.contains("\x1b["));

        let nf = Observation::new(
            "s",
            "username_checker",
            "e",
            EntityType::Url,
            "https://miss.example/johndoe",
            Verdict::NotFound,
            0.0,
            "404",
        );
        assert!(format_observation_line(&nf, false, true, false).is_none());
        assert!(format_observation_line(&nf, false, false, true).is_some());
    }

    #[test]
    fn test_verdict_summary_uses_clean_lowercase() {
        let mut m = std::collections::BTreeMap::new();
        m.insert("candidate".to_string(), 3);
        m.insert("confirmed".to_string(), 1);
        let s = render_verdict_summary(&m);
        assert_eq!(s, "candidate: 3, confirmed: 1");
        assert!(!s.contains("Verdict::"));
    }

    #[test]
    fn test_bridges_cli_parses_bare_and_csv() {
        let bare =
            Cli::try_parse_from(["prism", "scan", "--username", "alice", "--bridges"]).unwrap();
        if let Commands::Scan { bridges, .. } = bare.command {
            assert_eq!(bridges, Some(vec!["all".to_string()]));
        } else {
            panic!("expected scan");
        }
        let csv = Cli::try_parse_from([
            "prism",
            "scan",
            "--phone",
            "+919876543210",
            "--region",
            "IN",
            "--bridges",
            "phonsint,user-scanner",
        ])
        .unwrap();
        if let Commands::Scan { bridges, .. } = csv.command {
            assert_eq!(
                bridges,
                Some(vec!["phonsint".to_string(), "user-scanner".to_string()])
            );
        } else {
            panic!("expected scan");
        }
    }

    #[tokio::test]
    async fn test_serve_single_file_html_on_ephemeral_port() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_single_file_router("<h1>Report OK</h1>".to_string());
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = SafeHttpClient::for_local_mock_tests().unwrap();
        let resp = client
            .request(&format!("http://{addr}/"), "GET", None, None, false, None)
            .await
            .unwrap();
        assert_eq!(resp.status_code, 200);
        assert!(resp.text().contains("Report OK"));
        handle.abort();
    }

    #[tokio::test]
    async fn test_demo_case_end_to_end_offline() {
        let dir = tempfile::tempdir().unwrap();
        let (summary, _store) = demo::run_demo_case(
            Some(&dir.path().join("demo.db")),
            Some(&dir.path().join("exports")),
        )
        .await
        .unwrap();
        assert!(summary.entity_count >= 6);
        assert!(summary.observation_count >= 6);
        assert!(summary.edge_count >= 1);
        assert!(summary.correlation_count >= 1);
        assert!(summary
            .skipped_loud_modules
            .contains(&"phone_sms_recovery".to_string()));
        assert!(dir.path().join("exports/demo_scan.html").is_file());
    }
}
