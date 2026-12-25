mod demo;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;

use eframe::egui::{self, Color32, CornerRadius, FontId, Pos2, RichText, Sense, Stroke, Vec2};
use prism_bridges::{default_bridge_modules, run_doctor, DoctorCheck};
use prism_core::{
    CorrelationFinding, Edge, Entity, EntityType, ModuleContract, Observation, SafeHttpClient,
    ScanConfig, ScanOrchestrator, ScanStore, ScanSummary, Severity, TriageState, Verdict,
};
use prism_export::{
    export_csv, export_cypher, export_gexf, export_graphml, export_html, export_json,
    export_markdown, OllamaSummarizer,
};
use prism_modules::default_native_modules;

// Obsidian Glass design tokens (matching DESIGN.md)
const BG_CANVAS: Color32 = Color32::from_rgb(7, 11, 18);
const BG_RAIL: Color32 = Color32::from_rgb(12, 18, 30);
const SURFACE_GLASS: Color32 = Color32::from_rgb(20, 29, 46);
const BORDER_SUBTLE: Color32 = Color32::from_rgb(42, 56, 78);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(237, 242, 247);
const TEXT_SECONDARY: Color32 = Color32::from_rgb(148, 163, 184);
const ACCENT: Color32 = Color32::from_rgb(56, 189, 248);
const COL_CONFIRMED: Color32 = Color32::from_rgb(52, 211, 153);
const COL_CANDIDATE: Color32 = Color32::from_rgb(251, 191, 36);
const COL_CONFLICTING: Color32 = Color32::from_rgb(251, 113, 133);
const COL_BLOCKED: Color32 = Color32::from_rgb(249, 115, 22);
const COL_ERROR: Color32 = Color32::from_rgb(239, 68, 68);
const COL_MUTED: Color32 = Color32::from_rgb(100, 116, 139);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Launch,
    Results,
    Graph,
    Correlations,
    DoctorExports,
}

enum BgEvent {
    ScanFinished(Result<String, String>),
    OllamaBrief(Result<String, String>),
    DoctorUpdated(Vec<DoctorCheck>),
}

struct PrismDesktopApp {
    rt: tokio::runtime::Runtime,
    store: ScanStore,
    db_path: PathBuf,
    tab: Tab,
    status_line: String,
    busy: bool,
    tx: Sender<BgEvent>,
    rx: Receiver<BgEvent>,

    // Scan form fields
    seed_username: String,
    seed_email: String,
    seed_phone: String,
    seed_name: String,
    seed_domain: String,
    seed_doc_path: String,
    exclude_csv: String,
    max_depth: u32,
    include_bridges: bool,
    dry_run: bool,
    allow_loud: bool,

    // Active loaded scan data
    scans: Vec<ScanSummary>,
    active_scan_id: Option<String>,
    entities: Vec<Entity>,
    observations: Vec<Observation>,
    edges: Vec<Edge>,
    correlations: Vec<CorrelationFinding>,

    // Filters & selection
    verdict_filter: Option<Verdict>,
    hide_rejected: bool,
    selected_entity_id: Option<String>,
    node_positions: HashMap<String, Pos2>,
    dragging_node: Option<String>,

    // Doctor, Exports, Ollama
    doctor_checks: Vec<DoctorCheck>,
    export_preview: String,
    ollama_output: String,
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

fn verdict_color(v: Verdict) -> Color32 {
    match v {
        Verdict::Confirmed => COL_CONFIRMED,
        Verdict::Candidate => COL_CANDIDATE,
        Verdict::Conflicting => COL_CONFLICTING,
        Verdict::Blocked => COL_BLOCKED,
        Verdict::Error => COL_ERROR,
        Verdict::RateLimited | Verdict::NotFound | Verdict::Skipped => COL_MUTED,
    }
}

fn entity_color(t: EntityType) -> Color32 {
    match t {
        EntityType::Username | EntityType::PersonAlias => ACCENT,
        EntityType::Email => Color32::from_rgb(129, 140, 248),
        EntityType::Phone => COL_CONFIRMED,
        EntityType::Domain | EntityType::Ip => Color32::from_rgb(45, 212, 191),
        EntityType::FullName => Color32::from_rgb(244, 114, 182),
        EntityType::AvatarHash => COL_CANDIDATE,
        EntityType::Document | EntityType::MetadataLeak => COL_BLOCKED,
        EntityType::BreachFlag => COL_ERROR,
        EntityType::Url | EntityType::GeoPlace => Color32::from_rgb(148, 163, 184),
    }
}

fn severity_color(s: Severity) -> Color32 {
    match s {
        Severity::Critical => COL_ERROR,
        Severity::High => COL_CONFLICTING,
        Severity::Medium => COL_CANDIDATE,
        Severity::Low => ACCENT,
    }
}

fn apply_obsidian_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG_CANVAS;
    visuals.window_fill = SURFACE_GLASS;
    visuals.extreme_bg_color = BG_RAIL;
    visuals.faint_bg_color = Color32::from_rgb(16, 24, 38);
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(56, 189, 248, 65);
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.noninteractive.bg_fill = SURFACE_GLASS;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(24, 34, 54);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(32, 46, 72);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);
    visuals.widgets.active.bg_fill = Color32::from_rgb(14, 165, 233);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);
    ctx.set_visuals(visuals);
}

fn glass_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(20, 29, 46, 228))
        .stroke(Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(255, 255, 255, 22),
        ))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(egui::Margin::same(16))
}

impl PrismDesktopApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        apply_obsidian_theme(&cc.egui_ctx);
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        let db_path = default_db_path();
        let store = ScanStore::open(&db_path).expect("failed opening SQLite WAL store");
        let (tx, rx) = mpsc::channel();
        let doctor_checks = run_doctor(false);
        let mut app = Self {
            rt,
            store,
            db_path,
            tab: Tab::Launch,
            status_line: "Ready — Silent-Only OPSEC gate active.".to_string(),
            busy: false,
            tx,
            rx,
            seed_username: String::new(),
            seed_email: String::new(),
            seed_phone: String::new(),
            seed_name: String::new(),
            seed_domain: String::new(),
            seed_doc_path: String::new(),
            exclude_csv: String::new(),
            max_depth: 1,
            include_bridges: false,
            dry_run: true,
            allow_loud: false,
            scans: Vec::new(),
            active_scan_id: None,
            entities: Vec::new(),
            observations: Vec::new(),
            edges: Vec::new(),
            correlations: Vec::new(),
            verdict_filter: None,
            hide_rejected: true,
            selected_entity_id: None,
            node_positions: HashMap::new(),
            dragging_node: None,
            doctor_checks,
            export_preview: String::new(),
            ollama_output: String::new(),
        };
        app.refresh_scans();
        if let Some(first) = app.scans.first().map(|s| s.scan_id.clone()) {
            app.load_scan(&first);
        }
        app
    }

    fn refresh_scans(&mut self) {
        self.scans = self.store.list_scans(50).unwrap_or_default();
    }

    fn load_scan(&mut self, scan_id: &str) {
        self.active_scan_id = Some(scan_id.to_string());
        self.entities = self.store.get_entities(scan_id).unwrap_or_default();
        self.observations = self.store.get_observations(scan_id).unwrap_or_default();
        self.edges = self.store.get_edges(scan_id).unwrap_or_default();
        self.correlations = self.store.get_correlations(scan_id).unwrap_or_default();
        self.layout_graph_deterministic();
        self.status_line = format!(
            "Loaded {scan_id}: {} entities, {} observations, {} edges, {} correlations.",
            self.entities.len(),
            self.observations.len(),
            self.edges.len(),
            self.correlations.len()
        );
    }

    fn layout_graph_deterministic(&mut self) {
        let count = self.entities.len().max(1);
        for (idx, ent) in self.entities.iter().enumerate() {
            let angle = (idx as f32) * std::f32::consts::TAU / (count as f32);
            let ring = if ent.depth == 0 { 110.0 } else { 215.0 };
            self.node_positions
                .entry(ent.id.clone())
                .or_insert_with(|| Pos2::new(angle.cos() * ring, angle.sin() * ring));
        }
    }

    fn trigger_demo(&mut self) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.status_line = "Running 100% offline synthetic demo scan...".to_string();
        let store = self.store.clone();
        let tx = self.tx.clone();
        self.rt.spawn(async move {
            let res = demo::run_demo_into_store(&store)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(BgEvent::ScanFinished(res));
        });
    }

    fn trigger_scan(&mut self) {
        if self.busy {
            return;
        }
        let mut seeds = Vec::new();
        if !self.seed_username.trim().is_empty() {
            seeds.push(Entity::new(
                EntityType::Username,
                self.seed_username.trim(),
                0,
            ));
        }
        if !self.seed_email.trim().is_empty() {
            seeds.push(Entity::new(EntityType::Email, self.seed_email.trim(), 0));
        }
        if !self.seed_phone.trim().is_empty() {
            seeds.push(Entity::new(EntityType::Phone, self.seed_phone.trim(), 0));
        }
        if !self.seed_name.trim().is_empty() {
            seeds.push(Entity::new(EntityType::FullName, self.seed_name.trim(), 0));
        }
        if !self.seed_domain.trim().is_empty() {
            seeds.push(Entity::new(EntityType::Domain, self.seed_domain.trim(), 0));
        }
        if !self.seed_doc_path.trim().is_empty() {
            seeds.push(Entity::new(
                EntityType::Document,
                self.seed_doc_path.trim(),
                0,
            ));
        }
        if seeds.is_empty() {
            self.status_line = "Enter at least one seed value before launching a scan.".to_string();
            return;
        }

        let mut cfg = ScanConfig::new(seeds);
        cfg.max_depth = self.max_depth;
        cfg.dry_run = self.dry_run;
        cfg.allow_loud = self.allow_loud;
        for part in self.exclude_csv.split(',') {
            let clean = part.trim();
            if !clean.is_empty() {
                cfg.excludes.insert(clean.to_string());
            }
        }

        let mut mods: Vec<Arc<dyn ModuleContract>> = default_native_modules();
        if self.include_bridges {
            mods.extend(default_bridge_modules());
        }
        let store = self.store.clone();
        let tx = self.tx.clone();
        self.busy = true;
        self.status_line = format!("Running scan {}...", cfg.scan_id);

        self.rt.spawn(async move {
            let client = SafeHttpClient::new(cfg.timeout_seconds, cfg.per_host_rps, None).ok();
            let result = match ScanOrchestrator::new(mods, store, client) {
                Ok(orch) => orch
                    .run(cfg, false)
                    .await
                    .map(|s| s.scan_id)
                    .map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(BgEvent::ScanFinished(result));
        });
    }

    fn export_format(&mut self, fmt: &str) {
        let Some(sid) = self.active_scan_id.clone() else {
            self.status_line = "Load or run a scan first before exporting.".to_string();
            return;
        };
        let content = match fmt {
            "json" => export_json(&self.store, &sid),
            "csv" => export_csv(&self.store, &sid),
            "html" => export_html(&self.store, &sid),
            "md" => export_markdown(&self.store, &sid),
            "gexf" => export_gexf(&self.store, &sid),
            "graphml" => export_graphml(&self.store, &sid),
            "cypher" => export_cypher(&self.store, &sid),
            _ => return,
        };
        match content {
            Ok(text) => {
                let out_dir = std::env::var_os("HOME")
                    .map(|h| PathBuf::from(h).join("prismosint_exports"))
                    .unwrap_or_else(|| PathBuf::from("exports"));
                let _ = std::fs::create_dir_all(&out_dir);
                let file_path = out_dir.join(format!("{sid}.{fmt}"));
                match std::fs::write(&file_path, &text) {
                    Ok(()) => {
                        self.status_line = format!("Exported {}", file_path.display());
                        self.export_preview = text.chars().take(1800).collect();
                    }
                    Err(e) => self.status_line = format!("Export write failed: {e}"),
                }
            }
            Err(e) => self.status_line = format!("Export failed: {e}"),
        }
    }

    fn render_sidebar(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("nav_rail")
            .exact_width(224.0)
            .frame(
                egui::Frame::new()
                    .fill(BG_RAIL)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .inner_margin(egui::Margin::same(16)),
            )
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.label(
                    RichText::new("PrismOSINT")
                        .size(20.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    RichText::new("Rust Desktop • v0.1")
                        .size(11.0)
                        .color(TEXT_SECONDARY),
                );
                ui.add_space(12.0);

                let (badge_txt, badge_col) = if self.allow_loud {
                    ("LOUD ENABLED", COL_CANDIDATE)
                } else {
                    ("SILENT-ONLY LOCK", COL_CONFIRMED)
                };
                egui::Frame::new()
                    .fill(Color32::from_rgba_unmultiplied(
                        badge_col.r(),
                        badge_col.g(),
                        badge_col.b(),
                        28,
                    ))
                    .stroke(Stroke::new(1.0_f32, badge_col))
                    .corner_radius(CornerRadius::same(20))
                    .inner_margin(egui::Margin::symmetric(10, 4))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(badge_txt)
                                .size(10.5)
                                .strong()
                                .color(badge_col),
                        );
                    });

                ui.add_space(18.0);
                let items = [
                    (Tab::Launch, "Launch Scan"),
                    (Tab::Results, "Investigation Feed"),
                    (Tab::Graph, "Entity Graph"),
                    (Tab::Correlations, "Correlations"),
                    (Tab::DoctorExports, "Doctor & Exports"),
                ];
                for (tab, label) in items {
                    let active = self.tab == tab;
                    let fill = if active {
                        Color32::from_rgba_unmultiplied(56, 189, 248, 36)
                    } else {
                        Color32::TRANSPARENT
                    };
                    let txt_col = if active { ACCENT } else { TEXT_PRIMARY };
                    let btn = egui::Button::new(RichText::new(label).size(13.5).color(txt_col))
                        .fill(fill)
                        .stroke(if active {
                            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(56, 189, 248, 120))
                        } else {
                            Stroke::NONE
                        })
                        .min_size(Vec2::new(ui.available_width(), 36.0))
                        .corner_radius(CornerRadius::same(10));
                    if ui.add(btn).clicked() {
                        self.tab = tab;
                    }
                    ui.add_space(4.0);
                }

                ui.add_space(16.0);
                ui.separator();
                ui.add_space(8.0);
                ui.label(
                    RichText::new("Recent Scans")
                        .size(11.5)
                        .strong()
                        .color(TEXT_SECONDARY),
                );
                ui.add_space(4.0);
                let scan_list = self.scans.clone();
                egui::ScrollArea::vertical()
                    .max_height(240.0)
                    .show(ui, |ui| {
                        for s in scan_list {
                            let sel = self.active_scan_id.as_deref() == Some(s.scan_id.as_str());
                            if ui
                                .selectable_label(
                                    sel,
                                    format!("{} ({})", s.scan_id, s.observation_count),
                                )
                                .clicked()
                            {
                                self.load_scan(&s.scan_id);
                            }
                        }
                    });

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.label(
                        RichText::new("Public passive OSINT only.\nNo hidden handle recovery.")
                            .size(10.5)
                            .color(COL_MUTED),
                    );
                });
            });
    }

    fn render_launch(&mut self, ui: &mut egui::Ui) {
        ui.heading(
            RichText::new("Launch Defensive Audit")
                .size(24.0)
                .color(TEXT_PRIMARY),
        );
        ui.add_space(6.0);
        ui.label(
            RichText::new(
                "Multi-seed passive reconnaissance with strict SSRF, ZIP-bomb, and LOUD_MODULES guards.",
            )
            .color(TEXT_SECONDARY),
        );
        ui.add_space(14.0);

        glass_frame().show(ui, |ui| {
            egui::Grid::new("seed_grid")
                .num_columns(2)
                .spacing([16.0, 10.0])
                .show(ui, |ui| {
                    ui.label("Username");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.seed_username)
                            .desired_width(340.0)
                            .hint_text("e.g. johndoe"),
                    );
                    ui.end_row();
                    ui.label("Email");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.seed_email)
                            .desired_width(340.0)
                            .hint_text("e.g. johndoe@example.org"),
                    );
                    ui.end_row();
                    ui.label("Phone (offline E.164)");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.seed_phone)
                            .desired_width(340.0)
                            .hint_text("e.g. +1 555 234 5678"),
                    );
                    ui.end_row();
                    ui.label("Full Name");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.seed_name)
                            .desired_width(340.0)
                            .hint_text("e.g. John Doe"),
                    );
                    ui.end_row();
                    ui.label("Domain");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.seed_domain)
                            .desired_width(340.0)
                            .hint_text("e.g. example.org"),
                    );
                    ui.end_row();
                    ui.label("Local Document / Image");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.seed_doc_path)
                            .desired_width(340.0)
                            .hint_text("/path/to/deck.pptx or report.pdf or avatar.png"),
                    );
                    ui.end_row();
                    ui.label("Exclude (comma-separated)");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.exclude_csv)
                            .desired_width(340.0)
                            .hint_text("e.g. false_alias, unrelated.example"),
                    );
                    ui.end_row();
                    ui.label("Max Pivot Depth");
                    ui.add(egui::Slider::new(&mut self.max_depth, 0..=3));
                    ui.end_row();
                });

            ui.add_space(12.0);
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.dry_run, "Dry-run preview");
                ui.checkbox(&mut self.include_bridges, "Enable installed CLI bridges");
                ui.checkbox(&mut self.allow_loud, "Allow LOUD_MODULES (not recommended)");
            });
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                let run_btn =
                    egui::Button::new(RichText::new("Run Bounded Scan").color(BG_CANVAS).strong())
                        .fill(ACCENT)
                        .min_size(Vec2::new(160.0, 36.0));
                if ui.add_enabled(!self.busy, run_btn).clicked() {
                    self.trigger_scan();
                }
                if ui
                    .add_enabled(
                        !self.busy,
                        egui::Button::new("Load Synthetic Offline Demo")
                            .min_size(Vec2::new(210.0, 36.0)),
                    )
                    .clicked()
                {
                    self.trigger_demo();
                }
            });
        });

        ui.add_space(14.0);
        if let Some(sid) = &self.active_scan_id {
            glass_frame().show(ui, |ui| {
                ui.label(
                    RichText::new(format!("Active Scan: {sid}"))
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    RichText::new(format!(
                        "Entities: {}  •  Observations: {}  •  Edges: {}  •  Correlations: {}",
                        self.entities.len(),
                        self.observations.len(),
                        self.edges.len(),
                        self.correlations.len()
                    ))
                    .monospace()
                    .color(ACCENT),
                );
            });
        }
    }

    fn render_results(&mut self, ui: &mut egui::Ui) {
        ui.heading(
            RichText::new("Investigation Feed")
                .size(24.0)
                .color(TEXT_PRIMARY),
        );
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .selectable_label(self.verdict_filter.is_none(), "All")
                .clicked()
            {
                self.verdict_filter = None;
            }
            for v in [
                Verdict::Confirmed,
                Verdict::Candidate,
                Verdict::Conflicting,
                Verdict::Blocked,
                Verdict::Error,
                Verdict::Skipped,
                Verdict::NotFound,
            ] {
                let count = self.observations.iter().filter(|o| o.verdict == v).count();
                let label = format!("{} ({count})", v.as_str());
                if ui
                    .selectable_label(self.verdict_filter == Some(v), label)
                    .clicked()
                {
                    self.verdict_filter = Some(v);
                }
            }
            ui.checkbox(&mut self.hide_rejected, "Hide rejected");
        });
        ui.add_space(8.0);

        let rejected_ids: std::collections::BTreeSet<&str> = self
            .entities
            .iter()
            .filter(|e| e.triage_state == TriageState::Rejected)
            .map(|e| e.id.as_str())
            .collect();

        glass_frame().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                for obs in self.observations.clone() {
                    if let Some(vf) = self.verdict_filter {
                        if obs.verdict != vf {
                            continue;
                        }
                    }
                    if self.hide_rejected && rejected_ids.contains(obs.input_entity_id.as_str()) {
                        continue;
                    }
                    ui.horizontal(|ui| {
                        let vc = verdict_color(obs.verdict);
                        ui.label(
                            RichText::new(format!("{:<11}", obs.verdict.as_str()))
                                .monospace()
                                .strong()
                                .color(vc),
                        );
                        ui.label(
                            RichText::new(format!("[{}]", obs.source_tool))
                                .monospace()
                                .size(11.5)
                                .color(TEXT_SECONDARY),
                        );
                        ui.label(
                            RichText::new(obs.entity_type.as_str())
                                .monospace()
                                .size(11.5)
                                .color(ACCENT),
                        );
                        if ui
                            .link(RichText::new(&obs.value).monospace().color(TEXT_PRIMARY))
                            .clicked()
                        {
                            self.selected_entity_id = Some(obs.input_entity_id.clone());
                            self.tab = Tab::Graph;
                        }
                        ui.label(
                            RichText::new(format!("{:.2}", obs.confidence_score))
                                .monospace()
                                .color(TEXT_SECONDARY),
                        );
                    });
                    ui.label(
                        RichText::new(format!("   {}", obs.diagnostic_reason))
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                    );
                    ui.separator();
                }
            });
        });
    }

    fn render_graph(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading(
                RichText::new("Interactive Entity Graph")
                    .size(24.0)
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(16.0);
            ui.checkbox(&mut self.hide_rejected, "Hide rejected nodes");
        });
        ui.add_space(6.0);

        let available = ui.available_size();
        let drawer_w = if self.selected_entity_id.is_some() {
            300.0
        } else {
            0.0
        };
        let graph_w = (available.x - drawer_w - 16.0).max(320.0);

        ui.horizontal_top(|ui| {
            let (rect, response) = ui.allocate_exact_size(
                Vec2::new(graph_w, (available.y - 16.0).max(400.0)),
                Sense::click_and_drag(),
            );
            let painter = ui.painter_at(rect);
            painter.rect_filled(rect, CornerRadius::same(14), Color32::from_rgb(11, 16, 26));
            painter.rect_stroke(
                rect,
                CornerRadius::same(14),
                Stroke::new(1.0_f32, BORDER_SUBTLE),
                egui::StrokeKind::Inside,
            );
            let center = rect.center();

            let visible: Vec<Entity> = self
                .entities
                .iter()
                .filter(|e| !self.hide_rejected || e.triage_state != TriageState::Rejected)
                .cloned()
                .collect();
            let visible_ids: std::collections::BTreeSet<&str> =
                visible.iter().map(|e| e.id.as_str()).collect();

            // Edges
            for edge in &self.edges {
                if !visible_ids.contains(edge.source_id.as_str())
                    || !visible_ids.contains(edge.target_id.as_str())
                {
                    continue;
                }
                if let (Some(p1), Some(p2)) = (
                    self.node_positions.get(&edge.source_id),
                    self.node_positions.get(&edge.target_id),
                ) {
                    let s1 = center + p1.to_vec2();
                    let s2 = center + p2.to_vec2();
                    let col = if edge.verified {
                        Color32::from_rgba_unmultiplied(52, 211, 153, 180)
                    } else {
                        Color32::from_rgba_unmultiplied(148, 163, 184, 110)
                    };
                    painter.line_segment(
                        [s1, s2],
                        Stroke::new(if edge.verified { 2.0_f32 } else { 1.1_f32 }, col),
                    );
                }
            }

            // Nodes & pointer interaction
            let pointer_pos = response.interact_pointer_pos();
            if response.drag_started() {
                if let Some(pp) = pointer_pos {
                    for ent in &visible {
                        if let Some(np) = self.node_positions.get(&ent.id) {
                            if (center + np.to_vec2()).distance(pp) < 18.0 {
                                self.dragging_node = Some(ent.id.clone());
                                self.selected_entity_id = Some(ent.id.clone());
                                break;
                            }
                        }
                    }
                }
            }
            if response.dragged() {
                if let (Some(id), Some(delta)) = (&self.dragging_node, Some(response.drag_delta()))
                {
                    if let Some(pos) = self.node_positions.get_mut(id) {
                        *pos += delta;
                    }
                }
            }
            if response.drag_stopped() {
                self.dragging_node = None;
            }
            if response.clicked() {
                if let Some(pp) = pointer_pos {
                    let mut hit = None;
                    for ent in &visible {
                        if let Some(np) = self.node_positions.get(&ent.id) {
                            if (center + np.to_vec2()).distance(pp) < 18.0 {
                                hit = Some(ent.id.clone());
                                break;
                            }
                        }
                    }
                    self.selected_entity_id = hit;
                }
            }

            for ent in &visible {
                let np = self
                    .node_positions
                    .get(&ent.id)
                    .copied()
                    .unwrap_or(Pos2::ZERO);
                let sp = center + np.to_vec2();
                let selected = self.selected_entity_id.as_deref() == Some(ent.id.as_str());
                let col = entity_color(ent.entity_type);
                let radius = if selected {
                    15.0
                } else if ent.depth == 0 {
                    13.0
                } else {
                    10.0
                };
                painter.circle_filled(sp, radius, col);
                if selected {
                    painter.circle_stroke(sp, radius + 3.0, Stroke::new(2.0_f32, TEXT_PRIMARY));
                } else if ent.triage_state == TriageState::Pinned {
                    painter.circle_stroke(sp, radius + 2.5, Stroke::new(2.0_f32, COL_CANDIDATE));
                }
                let short_val: String = ent.value.chars().take(18).collect();
                painter.text(
                    sp + Vec2::new(0.0, radius + 9.0),
                    egui::Align2::CENTER_TOP,
                    short_val,
                    FontId::monospace(10.0),
                    TEXT_PRIMARY,
                );
            }

            // Evidence Drawer with persisted Accept / Reject / Pin controls
            if let Some(sel_id) = self.selected_entity_id.clone() {
                ui.add_space(10.0);
                egui::Frame::new()
                    .fill(SURFACE_GLASS)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(egui::Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_width(drawer_w - 28.0);
                        if let Some(ent) = self.entities.iter().find(|e| e.id == sel_id).cloned() {
                            ui.label(
                                RichText::new("Evidence Drawer")
                                    .size(15.0)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            ui.label(
                                RichText::new(&ent.id)
                                    .monospace()
                                    .size(11.0)
                                    .color(TEXT_SECONDARY),
                            );
                            ui.label(
                                RichText::new(ent.entity_type.as_str())
                                    .color(entity_color(ent.entity_type))
                                    .strong(),
                            );
                            ui.label(RichText::new(&ent.value).monospace().color(TEXT_PRIMARY));
                            ui.label(
                                RichText::new(format!("Triage: {}", ent.triage_state))
                                    .color(ACCENT),
                            );
                            ui.add_space(8.0);
                            ui.horizontal_wrapped(|ui| {
                                for (lbl, st, col) in [
                                    ("Accept", TriageState::Accepted, COL_CONFIRMED),
                                    ("Reject", TriageState::Rejected, COL_CONFLICTING),
                                    ("Pin", TriageState::Pinned, COL_CANDIDATE),
                                ] {
                                    if ui
                                        .add(egui::Button::new(RichText::new(lbl).color(col)))
                                        .clicked()
                                    {
                                        let _ = self.store.set_triage_state(&ent.id, st);
                                        if let Some(sid) = self.active_scan_id.clone() {
                                            self.load_scan(&sid);
                                        }
                                    }
                                }
                            });
                            ui.separator();
                            egui::ScrollArea::vertical()
                                .max_height(360.0)
                                .show(ui, |ui| {
                                    for o in self
                                        .observations
                                        .iter()
                                        .filter(|o| o.input_entity_id == sel_id)
                                    {
                                        ui.label(
                                            RichText::new(format!("[{}] {}", o.verdict, o.module))
                                                .strong()
                                                .color(verdict_color(o.verdict)),
                                        );
                                        ui.label(
                                            RichText::new(&o.diagnostic_reason)
                                                .size(11.5)
                                                .color(TEXT_SECONDARY),
                                        );
                                        if let Some(loc) = &o.evidence.source_location {
                                            ui.label(
                                                RichText::new(format!("loc: {loc}"))
                                                    .monospace()
                                                    .size(10.5)
                                                    .color(ACCENT),
                                            );
                                        }
                                        ui.add_space(6.0);
                                    }
                                });
                        }
                    });
            }
        });
    }

    fn render_correlations(&self, ui: &mut egui::Ui) {
        ui.heading(
            RichText::new("Correlations & Diagnostics")
                .size(24.0)
                .color(TEXT_PRIMARY),
        );
        ui.add_space(10.0);
        if self.correlations.is_empty() {
            glass_frame().show(ui, |ui| {
                ui.label(
                    RichText::new("No correlation rules fired yet. Run a scan or click 'Load Synthetic Offline Demo'.")
                        .color(TEXT_SECONDARY),
                );
            });
            return;
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for c in &self.correlations {
                glass_frame().show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(c.severity.as_str().to_ascii_uppercase())
                                .strong()
                                .color(severity_color(c.severity)),
                        );
                        ui.label(RichText::new(&c.title).strong().color(TEXT_PRIMARY));
                        ui.label(
                            RichText::new(format!("{:.0}%", c.confidence_score * 100.0))
                                .monospace()
                                .color(ACCENT),
                        );
                    });
                    ui.label(RichText::new(&c.description).color(TEXT_SECONDARY));
                    if let Some(pivot) = &c.suggested_pivot {
                        ui.label(
                            RichText::new(format!("Next pivot: {pivot}"))
                                .size(12.0)
                                .color(COL_CONFIRMED),
                        );
                    }
                });
                ui.add_space(8.0);
            }
        });
    }

    fn render_doctor_exports(&mut self, ui: &mut egui::Ui) {
        ui.heading(
            RichText::new("Doctor & Exports")
                .size(24.0)
                .color(TEXT_PRIMARY),
        );
        ui.add_space(10.0);

        glass_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Environment & Optional CLI Bridges")
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                if ui.button("Refresh Doctor").clicked() {
                    let tx = self.tx.clone();
                    std::thread::spawn(move || {
                        let _ = tx.send(BgEvent::DoctorUpdated(run_doctor(false)));
                    });
                }
                if ui.button("Probe Local Ollama (127.0.0.1)").clicked() {
                    let tx = self.tx.clone();
                    std::thread::spawn(move || {
                        let _ = tx.send(BgEvent::DoctorUpdated(run_doctor(true)));
                    });
                }
            });
            ui.add_space(6.0);
            for chk in &self.doctor_checks {
                let col = if chk.status == "ok" {
                    COL_CONFIRMED
                } else {
                    COL_CANDIDATE
                };
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{:<14}", chk.name))
                            .monospace()
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(
                        RichText::new(format!("{:<16}", chk.status))
                            .monospace()
                            .color(col),
                    );
                    ui.label(
                        RichText::new(&chk.detail)
                            .monospace()
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                    );
                });
            }
        });

        ui.add_space(12.0);
        glass_frame().show(ui, |ui| {
            ui.label(
                RichText::new("One-Click Safe Exports")
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                for fmt in ["json", "csv", "html", "md", "gexf", "graphml", "cypher"] {
                    if ui
                        .button(format!("Export {}", fmt.to_ascii_uppercase()))
                        .clicked()
                    {
                        self.export_format(fmt);
                    }
                }
                if ui.button("Local Ollama Brief").clicked() {
                    if let Some(sid) = self.active_scan_id.clone() {
                        let store = self.store.clone();
                        let tx = self.tx.clone();
                        self.status_line =
                            "Requesting local Ollama summary (127.0.0.1:11434)...".to_string();
                        self.rt.spawn(async move {
                            let res = OllamaSummarizer::default()
                                .summarize_scan(&store, &sid)
                                .await;
                            let msg = if res.enabled {
                                Ok(res.summary)
                            } else {
                                Err(res
                                    .error
                                    .unwrap_or_else(|| "Ollama unavailable".to_string()))
                            };
                            let _ = tx.send(BgEvent::OllamaBrief(msg));
                        });
                    }
                }
            });
            if !self.ollama_output.is_empty() {
                ui.add_space(8.0);
                ui.label(RichText::new("Ollama Brief:").strong().color(ACCENT));
                ui.label(RichText::new(&self.ollama_output).color(TEXT_SECONDARY));
            }
            if !self.export_preview.is_empty() {
                ui.add_space(8.0);
                egui::ScrollArea::vertical()
                    .max_height(180.0)
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(&self.export_preview)
                                .monospace()
                                .size(11.0)
                                .color(TEXT_SECONDARY),
                        );
                    });
            }
        });

        ui.add_space(8.0);
        ui.label(
            RichText::new(format!("SQLite WAL store: {}", self.db_path.display()))
                .monospace()
                .size(11.0)
                .color(COL_MUTED),
        );
    }
}

impl eframe::App for PrismDesktopApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok(evt) = self.rx.try_recv() {
            match evt {
                BgEvent::ScanFinished(Ok(sid)) => {
                    self.busy = false;
                    self.refresh_scans();
                    self.load_scan(&sid);
                    self.tab = Tab::Results;
                }
                BgEvent::ScanFinished(Err(err)) => {
                    self.busy = false;
                    self.status_line = format!("Scan error: {err}");
                }
                BgEvent::OllamaBrief(Ok(text)) => {
                    self.ollama_output = text;
                    self.status_line = "Local Ollama brief ready.".to_string();
                }
                BgEvent::OllamaBrief(Err(msg)) => {
                    self.ollama_output = msg.clone();
                    self.status_line = msg;
                }
                BgEvent::DoctorUpdated(checks) => {
                    self.doctor_checks = checks;
                    self.status_line = "Doctor diagnostics refreshed.".to_string();
                }
            }
        }

        self.render_sidebar(ctx);

        egui::TopBottomPanel::bottom("status_bar")
            .frame(
                egui::Frame::new()
                    .fill(BG_RAIL)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .inner_margin(egui::Margin::symmetric(16, 6)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let dot_col = if self.busy {
                        COL_CANDIDATE
                    } else {
                        COL_CONFIRMED
                    };
                    ui.label(RichText::new("●").color(dot_col));
                    ui.label(
                        RichText::new(&self.status_line)
                            .size(12.0)
                            .color(TEXT_SECONDARY),
                    );
                });
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(BG_CANVAS)
                    .inner_margin(egui::Margin::same(20)),
            )
            .show(ctx, |ui| match self.tab {
                Tab::Launch => self.render_launch(ui),
                Tab::Results => self.render_results(ui),
                Tab::Graph => self.render_graph(ui),
                Tab::Correlations => self.render_correlations(ui),
                Tab::DoctorExports => self.render_doctor_exports(ui),
            });
    }
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!("prismosint-desktop {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.iter().any(|a| a == "--self-check") {
        let store = ScanStore::open_in_memory().expect("SQLite WAL init");
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        let sid = rt
            .block_on(demo::run_demo_into_store(&store))
            .expect("demo scan");
        let summary = store
            .get_scan_summary(&sid)
            .expect("summary")
            .expect("exists");
        println!(
            "self-check ok: scan={sid} entities={} observations={} edges={} correlations={}",
            summary.entity_count,
            summary.observation_count,
            summary.edge_count,
            summary.correlation_count
        );
        return Ok(());
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("PrismOSINT — Defensive Footprint Console")
            .with_inner_size([1360.0, 860.0])
            .with_min_inner_size([960.0, 640.0]),
        ..Default::default()
    };
    eframe::run_native(
        "PrismOSINT",
        options,
        Box::new(|cc| Ok(Box::new(PrismDesktopApp::new(cc)))),
    )
}
