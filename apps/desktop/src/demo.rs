use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use image::{ImageBuffer, Rgb};
use prism_core::{
    CorrelationEngine, Entity, EntityType, ModuleContract, SafeHttpClient, ScanConfig,
    ScanOrchestrator, ScanStore,
};
use prism_modules::{default_native_modules, find_similar_avatars, UsernameCheckerModule};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn make_avatar(size: u32) -> Vec<u8> {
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

fn make_pptx(path: &Path, avatar: &[u8]) -> Result<()> {
    let file = std::fs::File::create(path)?;
    let mut zw = ZipWriter::new(file);
    let opts = SimpleFileOptions::default();
    zw.start_file("docProps/core.xml", opts)?;
    zw.write_all(br#"<cp:coreProperties><dc:creator>John Doe</dc:creator></cp:coreProperties>"#)?;
    zw.start_file("docProps/app.xml", opts)?;
    zw.write_all(br#"<Properties><Application>LibreOffice 24.8</Application></Properties>"#)?;
    zw.start_file("ppt/notesSlides/notesSlide1.xml", opts)?;
    zw.write_all(br#"<p:notes><a:t>Audit note: johndoe@example.org</a:t></p:notes>"#)?;
    zw.start_file("ppt/slides/_rels/slide1.xml.rels", opts)?;
    zw.write_all(
        br#"<Relationships><Relationship Target="https://johndoe.example/brief"/></Relationships>"#,
    )?;
    zw.start_file("ppt/media/image1.png", opts)?;
    zw.write_all(avatar)?;
    zw.finish()?;
    Ok(())
}

pub async fn run_demo_into_store(store: &ScanStore) -> Result<String> {
    let tmp = tempfile::tempdir()?;
    let pptx = tmp.path().join("team_brief.pptx");
    let av_a = tmp.path().join("avatar_johndoe_128.png");
    let png_a = make_avatar(128);
    let png_b = make_avatar(64);
    std::fs::write(&av_a, &png_a)?;
    make_pptx(&pptx, &png_a)?;

    let mut modules: Vec<Arc<dyn ModuleContract>> = default_native_modules()
        .into_iter()
        .filter(|m| m.name() != "username_checker" && m.name() != "domain_footprint")
        .collect();
    modules.push(Arc::new(UsernameCheckerModule::with_rules(vec![], false)));

    let mut cfg = ScanConfig::new(vec![
        Entity::new(EntityType::Username, "johndoe", 0),
        Entity::new(EntityType::Email, "johndoe@example.org", 0),
        Entity::new(EntityType::Phone, "+1 555 234 5678", 0),
        Entity::new(EntityType::FullName, "John Doe", 0),
        Entity::new(EntityType::Document, pptx.display().to_string(), 0),
        Entity::new(EntityType::Document, av_a.display().to_string(), 0),
    ]);
    cfg.scan_id = "scan_demo_johndoe".to_string();
    cfg.max_depth = 1;

    let client = SafeHttpClient::for_local_mock_tests()?;
    let orch = ScanOrchestrator::new(modules, store.clone(), Some(client))?;
    orch.run(cfg.clone(), false).await?;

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
        format!("Resized avatar matched dHash {h_b}."),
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
    Ok(cfg.scan_id)
}
