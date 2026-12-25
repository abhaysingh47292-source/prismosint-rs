#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use prism_bridges::{default_bridge_modules, run_doctor, select_bridge_modules, DoctorCheck};
use prism_core::{
    Entity, EntityType, ModuleContract, SafeHttpClient, ScanConfig, ScanOrchestrator, ScanStore,
    TriageState, LOUD_MODULES,
};
use prism_export::{
    export_csv, export_cypher, export_gexf, export_graphml, export_html, export_json,
    export_markdown, OllamaSummarizer, SummaryResult,
};
use prism_modules::default_native_modules;
use serde::Deserialize;
use serde_json::{json, Value};

struct TauriState {
    store: ScanStore,
}

#[derive(Deserialize)]
struct StartScanPayload {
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

fn default_db_path() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME") {
        PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("prismosint-rs")
            .join("scans.db")
    } else {
        PathBuf::from("prismosint.db")
    }
}

fn decode_base64_simple(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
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

#[tauri::command]
fn cmd_health() -> Value {
    json!({
        "status": "ok",
        "service": "prismosint-tauri",
        "bind_default": "local-ipc",
        "loud_modules": LOUD_MODULES.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
    })
}

#[tauri::command]
fn cmd_doctor(check_ollama: Option<bool>) -> Value {
    let checks: Vec<DoctorCheck> = run_doctor(check_ollama.unwrap_or(false));
    json!({ "checks": checks })
}

#[tauri::command]
fn cmd_list_scans(state: tauri::State<'_, TauriState>) -> Result<Value, String> {
    let scans = state.store.list_scans(50).map_err(|e| e.to_string())?;
    Ok(json!({ "scans": scans }))
}

#[tauri::command]
fn cmd_get_scan(
    state: tauri::State<'_, TauriState>,
    scan_id: String,
) -> Result<Value, String> {
    let summary = state
        .store
        .get_scan_summary(&scan_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("scan '{scan_id}' not found"))?;
    Ok(json!({
        "summary": summary,
        "entities": state.store.get_entities(&scan_id).unwrap_or_default(),
        "observations": state.store.get_observations(&scan_id).unwrap_or_default(),
        "edges": state.store.get_edges(&scan_id).unwrap_or_default(),
        "correlations": state.store.get_correlations(&scan_id).unwrap_or_default(),
    }))
}

#[tauri::command]
async fn cmd_start_scan(
    state: tauri::State<'_, TauriState>,
    payload: StartScanPayload,
) -> Result<Value, String> {
    let mut seeds = Vec::new();
    if let (Some(t), Some(v)) = (&payload.seed_type, &payload.seed_value) {
        if !v.trim().is_empty() {
            let et = EntityType::from_str(t).unwrap_or(EntityType::Username);
            seeds.push(Entity::new(et, v.trim(), 0));
        }
    }
    if let Some(u) = payload.username.as_deref().filter(|s| !s.trim().is_empty()) {
        seeds.push(Entity::new(EntityType::Username, u.trim(), 0));
    }
    if let Some(e) = payload.email.as_deref().filter(|s| !s.trim().is_empty()) {
        seeds.push(Entity::new(EntityType::Email, e.trim(), 0));
    }
    if let Some(p) = payload.phone.as_deref().filter(|s| !s.trim().is_empty()) {
        seeds.push(Entity::new(EntityType::Phone, p.trim(), 0));
    }
    if let Some(n) = payload.name.as_deref().filter(|s| !s.trim().is_empty()) {
        seeds.push(Entity::new(EntityType::FullName, n.trim(), 0));
    }
    if let Some(d) = payload.domain.as_deref().filter(|s| !s.trim().is_empty()) {
        seeds.push(Entity::new(EntityType::Domain, d.trim(), 0));
    }
    if let Some(dp) = payload.doc_path.as_deref().filter(|s| !s.trim().is_empty()) {
        seeds.push(Entity::new(EntityType::Document, dp.trim(), 0));
    }
    if seeds.is_empty() {
        return Err("Provide at least one seed value.".to_string());
    }

    let mut cfg = ScanConfig::new(seeds);
    cfg.max_depth = payload.max_depth;
    cfg.bridge_timeout_seconds = payload.bridge_timeout.clamp(10.0, 600.0);
    cfg.dry_run = payload.dry_run;
    cfg.allow_loud = payload.allow_loud;
    if let Some(r) = payload.region {
        cfg.default_phone_region = r.to_ascii_uppercase();
    }
    for ex in payload.excludes {
        if !ex.trim().is_empty() {
            cfg.excludes.insert(ex.trim().to_string());
        }
    }

    let sid = cfg.scan_id.clone();
    let allow_loud = cfg.allow_loud;
    let mut mods: Vec<Arc<dyn ModuleContract>> = default_native_modules();
    if !payload.bridges.is_empty() {
        mods.extend(select_bridge_modules(&payload.bridges));
    } else if payload.include_bridges {
        mods.extend(default_bridge_modules());
    }
    let store = state.store.clone();
    let client = SafeHttpClient::new(cfg.timeout_seconds, cfg.per_host_rps, None)
        .map_err(|e| e.to_string())?;
    let orch = ScanOrchestrator::new(mods, store, Some(client)).map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ = orch.run(cfg, false).await;
    });
    Ok(json!({ "scan_id": sid, "status": "running", "allow_loud": allow_loud }))
}

#[tauri::command]
fn cmd_triage_entity(
    app_state: tauri::State<'_, TauriState>,
    entity_id: String,
    state: String,
) -> Result<Value, String> {
    let parsed = TriageState::from_str(&state).map_err(|e| e.to_string())?;
    let rows = app_state
        .store
        .set_triage_state(&entity_id, parsed)
        .map_err(|e| e.to_string())?;
    Ok(json!({ "entity_id": entity_id, "state": parsed.as_str(), "updated": rows }))
}

#[tauri::command]
fn cmd_upload_file(filename: String, content_base64: String) -> Result<Value, String> {
    let safe_name = Path::new(&filename)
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
    if safe_name.is_empty() || !allowed || content_base64.len() > 35_000_000 {
        return Err("Invalid filename, extension, or file size exceeded.".to_string());
    }
    let dir = std::env::temp_dir().join("prismosint_uploads");
    let _ = std::fs::create_dir_all(&dir);
    let dest = dir.join(&safe_name);
    let bytes = decode_base64_simple(&content_base64).ok_or("Invalid base64 payload")?;
    std::fs::write(&dest, bytes).map_err(|e| e.to_string())?;
    Ok(json!({ "path": dest.display().to_string(), "filename": safe_name }))
}

#[tauri::command]
fn cmd_export_scan(
    state: tauri::State<'_, TauriState>,
    scan_id: String,
    fmt: String,
) -> Result<String, String> {
    let res = match fmt.to_ascii_lowercase().as_str() {
        "json" => export_json(&state.store, &scan_id),
        "csv" => export_csv(&state.store, &scan_id),
        "html" => export_html(&state.store, &scan_id),
        "md" | "markdown" => export_markdown(&state.store, &scan_id),
        "gexf" => export_gexf(&state.store, &scan_id),
        "graphml" => export_graphml(&state.store, &scan_id),
        "cypher" => export_cypher(&state.store, &scan_id),
        other => return Err(format!("Unsupported export format '{other}'")),
    };
    res.map_err(|e| e.to_string())
}

#[tauri::command]
async fn cmd_ollama_summary(
    state: tauri::State<'_, TauriState>,
    scan_id: String,
    model: Option<String>,
) -> Result<SummaryResult, String> {
    let ol = OllamaSummarizer {
        model: model.unwrap_or_else(|| "qwen2.5:1.5b".to_string()),
        ..Default::default()
    };
    Ok(ol.summarize_scan(&state.store, &scan_id).await)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!("prismosint-tauri {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let store = ScanStore::open(default_db_path()).expect("failed opening SQLite WAL store");
    tauri::Builder::default()
        .manage(TauriState { store })
        .invoke_handler(tauri::generate_handler![
            cmd_health,
            cmd_doctor,
            cmd_list_scans,
            cmd_get_scan,
            cmd_start_scan,
            cmd_triage_entity,
            cmd_upload_file,
            cmd_export_scan,
            cmd_ollama_summary,
        ])
        .run(tauri::generate_context!())
        .expect("error running PrismOSINT Tauri v2 desktop app");
}
