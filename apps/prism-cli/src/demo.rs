use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Result;
use image::{ImageBuffer, Rgb};
use prism_core::{
    CorrelationEngine, Entity, EntityType, ModuleContract, SafeHttpClient, ScanConfig,
    ScanOrchestrator, ScanStore, ScanSummary,
};
use prism_export::{export_html, export_json, export_markdown};
use prism_modules::{
    default_native_modules, find_similar_avatars, DocumentMetadataModule, UsernameCheckerModule,
};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn make_synthetic_avatar(size: u32) -> Vec<u8> {
    let mut img: ImageBuffer<Rgb<u8>, Vec<u8>> = ImageBuffer::new(128, 128);
    for (x, y, p) in img.enumerate_pixels_mut() {
        *p = if (16..112).contains(&x) && (16..112).contains(&y) {
            if (36..92).contains(&x) && (36..92).contains(&y) {
                Rgb([237, 242, 247])
            } else {
                Rgb([56, 189, 248])
            }
        } else {
            Rgb([14, 21, 34])
        };
    }
    let resized = image::imageops::resize(&img, size, size, image::imageops::FilterType::Lanczos3);
    let mut buf = Vec::new();
    let _ = image::DynamicImage::ImageRgb8(resized)
        .write_to(&mut std::io::Cursor::new(&mut buf), image::ImageFormat::Png);
    buf
}

fn make_synthetic_pptx(path: &Path, avatar: &[u8]) -> Result<()> {
    let file = std::fs::File::create(path)?;
    let mut zw = ZipWriter::new(file);
    let opts = SimpleFileOptions::default();
    zw.start_file("docProps/core.xml", opts)?;
    zw.write_all(br#"<cp:coreProperties><dc:creator>John Doe</dc:creator></cp:coreProperties>"#)?;
    zw.start_file("docProps/app.xml", opts)?;
    zw.write_all(br#"<Properties><Application>LibreOffice 24.8</Application></Properties>"#)?;
    zw.start_file("ppt/notesSlides/notesSlide1.xml", opts)?;
    zw.write_all(br#"<p:notes><a:t>Synthetic audit contact: johndoe@example.org</a:t></p:notes>"#)?;
    zw.start_file("ppt/slides/_rels/slide1.xml.rels", opts)?;
    zw.write_all(
        br#"<Relationships><Relationship Target="https://johndoe.example/brief"/></Relationships>"#,
    )?;
    zw.start_file("ppt/media/image1.png", opts)?;
    zw.write_all(avatar)?;
    zw.finish()?;
    Ok(())
}

pub async fn run_demo_case(
    db_path: Option<&Path>,
    export_dir: Option<&Path>,
) -> Result<(ScanSummary, ScanStore)> {
    let store = match db_path {
        Some(p) => ScanStore::open(p)?,
        None => ScanStore::open_in_memory()?,
    };
    let tmp = tempfile::tempdir()?;
    let pptx = tmp.path().join("team_brief.pptx");
    let av_a = tmp.path().join("avatar_johndoe_128.png");
    let av_b = tmp.path().join("avatar_jdoe_sec_64.png");
    let png_a = make_synthetic_avatar(128);
    let png_b = make_synthetic_avatar(64);
    std::fs::write(&av_a, &png_a)?;
    std::fs::write(&av_b, &png_b)?;
    make_synthetic_pptx(&pptx, &png_a)?;

    // Keep demo fully offline: no live outbound requests to .example hosts.
    let mut modules: Vec<Arc<dyn ModuleContract>> = default_native_modules()
        .into_iter()
        .filter(|m| m.name() != "username_checker" && m.name() != "domain_footprint")
        .collect();
    modules.push(Arc::new(UsernameCheckerModule::with_rules(vec![], false)));
    let _ = DocumentMetadataModule;

    let seeds = vec![
        Entity::new(EntityType::Username, "johndoe", 0),
        Entity::new(EntityType::Email, "johndoe@example.org", 0),
        Entity::new(EntityType::Phone, "+1 555 234 5678", 0),
        Entity::new(EntityType::FullName, "John Doe", 0),
        Entity::new(EntityType::Document, pptx.display().to_string(), 0),
        Entity::new(EntityType::Document, av_a.display().to_string(), 0),
    ];
    let mut cfg = ScanConfig::new(seeds);
    cfg.scan_id = "scan_demo_johndoe".to_string();
    cfg.max_depth = 1;
    cfg.max_pivots = 24;
    cfg.allow_loud = false;

    let client = SafeHttpClient::for_local_mock_tests()?;
    let orch = ScanOrchestrator::new(modules, store.clone(), Some(client))?;
    orch.run(cfg.clone(), false).await?;

    // Add second unrelated handle sharing resized avatar to demonstrate cross-alias pHash correlation.
    let alt = Entity::new(EntityType::Username, "jdoe_sec", 0);
    store.upsert_entity(&cfg.scan_id, &alt)?;
    let h_b = prism_modules::compute_dhash(&png_b)?;
    let mut obs_b = prism_core::Observation::new(
        &cfg.scan_id,
        "avatar_hash",
        &alt.id,
        EntityType::AvatarHash,
        &h_b,
        prism_core::Verdict::Confirmed,
        0.94,
        format!("Computed 64-bit dHash {h_b} from resized synthetic avatar."),
    );
    obs_b.evidence.matched_marker = Some("dhash-computed".to_string());
    obs_b.evidence.negative_marker_absent = Some(true);
    store.add_observation(&obs_b)?;

    let all_obs = store.get_observations(&cfg.scan_id)?;
    for edge in find_similar_avatars(&all_obs, 8) {
        store.add_edge(&cfg.scan_id, &edge)?;
    }

    let engine = CorrelationEngine::default_engine()?;
    let (findings, corr_edges) = engine.evaluate(
        &cfg.scan_id,
        &store.get_entities(&cfg.scan_id)?,
        &store.get_observations(&cfg.scan_id)?,
        &store.get_edges(&cfg.scan_id)?,
    );
    for edge in &corr_edges {
        store.add_edge(&cfg.scan_id, edge)?;
    }
    let existing: std::collections::BTreeSet<String> = store
        .get_correlations(&cfg.scan_id)?
        .into_iter()
        .map(|c| c.rule_id)
        .collect();
    for f in findings {
        if !existing.contains(&f.rule_id) {
            store.add_correlation(&f)?;
        }
    }

    let summary = store
        .get_scan_summary(&cfg.scan_id)?
        .expect("demo scan summary exists");

    if let Some(dir) = export_dir {
        std::fs::create_dir_all(dir)?;
        std::fs::write(
            dir.join("demo_scan.json"),
            export_json(&store, &summary.scan_id)?,
        )?;
        std::fs::write(
            dir.join("demo_scan.md"),
            export_markdown(&store, &summary.scan_id)?,
        )?;
        std::fs::write(
            dir.join("demo_scan.html"),
            export_html(&store, &summary.scan_id)?,
        )?;
    }

    let _ = PathBuf::new();
    Ok((summary, store))
}
