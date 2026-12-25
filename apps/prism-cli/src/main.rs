mod demo;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use axum::{
    extract::{Path as AxumPath, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use clap::{Parser, Subcommand};
use prism_bridges::{default_bridge_modules, find_binary, run_doctor};
use prism_core::{
    Entity, EntityType, ModuleContract, SafeHttpClient, ScanConfig, ScanOrchestrator, ScanStore,
    TriageState, LOUD_MODULES,
};
use prism_export::{
    export_csv, export_cypher, export_gexf, export_graphml, export_html, export_json,
    export_markdown, OllamaSummarizer,
};
use prism_modules::{default_native_modules, import_rules_from_file};
use serde::Deserialize;
use tower_http::services::ServeDir;

#[derive(Parser)]
#[command(
    name = "prism",
    version,
    about = "PrismOSINT-RS — silent-by-default defensive digital-footprint reconnaissance CLI"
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
    /// Run a bounded, silent-by-default multi-seed scan
    Scan {
        #[arg(long)]
        username: Vec<String>,
        #[arg(long)]
        email: Vec<String>,
        #[arg(long)]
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
        #[arg(long, default_value_t = 2)]
        max_depth: u32,
        #[arg(long, default_value_t = 50)]
        max_pivots: usize,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long)]
        exclude: Vec<String>,
        #[arg(long)]
        exclude_file: Option<PathBuf>,
        #[arg(long)]
        bridges: bool,
        #[arg(long)]
        allow_loud: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, default_value = "US")]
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
    /// Launch local embedded API + compiled Obsidian Glass web UI server on 127.0.0.1
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8000)]
        port: u16,
        #[arg(long, default_value = "prismosint.db")]
        db: PathBuf,
        #[arg(long)]
        web_dist: Option<PathBuf>,
        #[arg(long)]
        open: bool,
    },
    /// Launch the native clickable PrismOSINT Desktop GUI binary
    Gui,
}

#[derive(Clone)]
struct AppState {
    store: ScanStore,
}

#[derive(Deserialize)]
struct StartScanBody {
    seed_type: String,
    seed_value: String,
    #[serde(default = "default_depth")]
    max_depth: u32,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    allow_loud: bool,
    #[serde(default)]
    include_bridges: bool,
}
fn default_depth() -> u32 {
    2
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
    let cwd_dist = PathBuf::from("web_dist");
    if cwd_dist.is_dir() {
        return cwd_dist;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(root) = exe.parent().and_then(Path::parent).and_then(Path::parent) {
            let candidate = root.join("web_dist");
            if candidate.is_dir() {
                return candidate;
            }
        }
    }
    cwd_dist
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

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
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
            username,
            email,
            phone,
            name,
            domain,
            place,
            doc,
            image,
            max_depth,
            max_pivots,
            filter,
            exclude,
            exclude_file,
            bridges,
            allow_loud,
            dry_run,
            region,
            db,
        } => {
            let mut seeds = Vec::new();
            for v in username {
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
                bail!("Provide at least one seed (--username, --email, --phone, --name, --domain, --place, --doc, or --image).");
            }

            let mut cfg = ScanConfig::new(seeds);
            cfg.max_depth = max_depth;
            cfg.max_pivots = max_pivots;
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

            let store = ScanStore::open(&db)?;
            let mut mods: Vec<Arc<dyn ModuleContract>> = default_native_modules();
            if bridges {
                mods.extend(default_bridge_modules());
            }
            let client = SafeHttpClient::new(cfg.timeout_seconds, cfg.per_host_rps, None)?;
            let orch = ScanOrchestrator::new(mods, store, Some(client))?;
            let summary = orch.run(cfg, false).await?;
            println!("Scan completed: {}", summary.scan_id);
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
            let content = match format.to_ascii_lowercase().as_str() {
                "json" => export_json(&store, &scan)?,
                "csv" => export_csv(&store, &scan)?,
                "html" => export_html(&store, &scan)?,
                "md" | "markdown" => export_markdown(&store, &scan)?,
                "gexf" => export_gexf(&store, &scan)?,
                "graphml" => export_graphml(&store, &scan)?,
                "cypher" => export_cypher(&store, &scan)?,
                other => bail!("Unsupported export format '{other}'."),
            };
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
            if let Some(path) = from_file {
                let rs = import_rules_from_file(&path, dry_run, output.as_deref())?;
                println!(
                    "Validated {} rule(s) from {}.",
                    rs.sites.len(),
                    path.display()
                );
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

            let store = ScanStore::open(&db)?;
            let state = AppState { store };
            let dist = find_web_dist(web_dist);

            let app = Router::new()
                .route("/api/health", get(|| async {
                    Json(serde_json::json!({
                        "status": "ok",
                        "service": "prismosint-rs",
                        "bind_default": "127.0.0.1",
                        "loud_modules": LOUD_MODULES.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
                    }))
                }))
                .route("/api/doctor", get(|| async {
                    Json(serde_json::json!({ "checks": run_doctor(false) }))
                }))
                .route("/api/scans", get(|State(st): State<AppState>| async move {
                    let scans = st.store.list_scans(50).unwrap_or_default();
                    Json(serde_json::json!({ "scans": scans }))
                }))
                .route("/api/scans", post(|State(st): State<AppState>, Json(body): Json<StartScanBody>| async move {
                    let et = EntityType::from_str(&body.seed_type).unwrap_or(EntityType::Username);
                    let mut cfg = ScanConfig::new(vec![Entity::new(et, body.seed_value, 0)]);
                    cfg.max_depth = body.max_depth;
                    cfg.dry_run = body.dry_run;
                    cfg.allow_loud = body.allow_loud;
                    let sid = cfg.scan_id.clone();
                    let mut mods = default_native_modules();
                    if body.include_bridges {
                        mods.extend(default_bridge_modules());
                    }
                    let client = SafeHttpClient::new(cfg.timeout_seconds, cfg.per_host_rps, None).ok();
                    if let Ok(orch) = ScanOrchestrator::new(mods, st.store.clone(), client) {
                        tokio::spawn(async move {
                            let _ = orch.run(cfg, false).await;
                        });
                    }
                    Json(serde_json::json!({ "scan_id": sid, "status": "running", "allow_loud": body.allow_loud }))
                }))
                .route("/api/scans/{scan_id}", get(|State(st): State<AppState>, AxumPath(sid): AxumPath<String>| async move {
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
                        ).into_response(),
                        _ => (StatusCode::NOT_FOUND, Json(serde_json::json!({ "detail": "scan not found" }))).into_response(),
                    }
                }))
                .route("/api/scans/{scan_id}/export/{fmt}", get(|State(st): State<AppState>, AxumPath((sid, fmt)): AxumPath<(String, String)>| async move {
                    let res = match fmt.to_ascii_lowercase().as_str() {
                        "json" => export_json(&st.store, &sid),
                        "csv" => export_csv(&st.store, &sid),
                        "html" => export_html(&st.store, &sid),
                        "md" | "markdown" => export_markdown(&st.store, &sid),
                        "gexf" => export_gexf(&st.store, &sid),
                        "graphml" => export_graphml(&st.store, &sid),
                        "cypher" => export_cypher(&st.store, &sid),
                        _ => return (StatusCode::BAD_REQUEST, "unsupported format").into_response(),
                    };
                    match res {
                        Ok(text) => (StatusCode::OK, text).into_response(),
                        Err(e) => (StatusCode::NOT_FOUND, e.to_string()).into_response(),
                    }
                }))
                .route("/api/scans/{scan_id}/brief", post(|State(st): State<AppState>, AxumPath(sid): AxumPath<String>, Query(q): Query<BriefQuery>| async move {
                    let ol = OllamaSummarizer { model: q.model, ..Default::default() };
                    Json(ol.summarize_scan(&st.store, &sid).await)
                }))
                .fallback_service(ServeDir::new(dist))
                .with_state(state);

            println!("PrismOSINT-RS listening at http://{host}:{port}");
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
    fn test_verdict_summary_uses_clean_lowercase() {
        let mut m = std::collections::BTreeMap::new();
        m.insert("candidate".to_string(), 3);
        m.insert("confirmed".to_string(), 1);
        let s = render_verdict_summary(&m);
        assert_eq!(s, "candidate: 3, confirmed: 1");
        assert!(!s.contains("Verdict::"));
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
