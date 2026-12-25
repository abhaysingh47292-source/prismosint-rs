pub mod avatar_hash;
pub mod doc_metadata;
pub mod domain_footprint;
pub mod email;
pub mod phone;
pub mod username;
pub mod variants;

pub use avatar_hash::{
    compute_dhash, detect_image_magic, find_similar_avatars, hamming_distance, AvatarHashModule,
};
pub use doc_metadata::{parse_ooxml_file, parse_pdf_file, DocumentMetadataModule};
pub use domain_footprint::{parse_crtsh_subdomains, parse_html_metadata, DomainFootprintModule};
pub use email::{gravatar_hash, is_valid_email, BreachFlagStubModule, EmailAnalyzerModule};
pub use phone::{normalize_e164_offline, PhoneAnalyzerModule, PhoneLoudRecoveryStub};
pub use username::{
    detect_and_convert_rules, fetch_and_validate_rules, import_rules_from_file,
    load_default_site_rules, normalize_username, validate_ruleset_json, SiteRule, SiteRuleset,
    UsernameCheckerModule,
};
pub use variants::{build_manual_dork_links, generate_variants, UsernameVariantModule};

use prism_core::ModuleContract;
use std::sync::Arc;

pub fn default_native_modules() -> Vec<Arc<dyn ModuleContract>> {
    vec![
        Arc::new(UsernameCheckerModule::default_synthetic()),
        Arc::new(PhoneAnalyzerModule),
        Arc::new(PhoneLoudRecoveryStub),
        Arc::new(EmailAnalyzerModule),
        Arc::new(BreachFlagStubModule),
        Arc::new(DocumentMetadataModule),
        Arc::new(AvatarHashModule),
        Arc::new(DomainFootprintModule),
        Arc::new(UsernameVariantModule::default()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageBuffer, Rgb};
    use prism_core::{Entity, EntityType, SafeHttpClient, ScanConfig, ScanContext, Verdict};
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    fn make_avatar(size: u32) -> Vec<u8> {
        let mut img: ImageBuffer<Rgb<u8>, Vec<u8>> = ImageBuffer::new(128, 128);
        for (x, y, p) in img.enumerate_pixels_mut() {
            let color = if (16..112).contains(&x) && (16..112).contains(&y) {
                if (36..92).contains(&x) && (36..92).contains(&y) {
                    Rgb([240, 244, 248])
                } else {
                    Rgb([56, 189, 248])
                }
            } else {
                Rgb([12, 20, 34])
            };
            *p = color;
        }
        let resized =
            image::imageops::resize(&img, size, size, image::imageops::FilterType::Lanczos3);
        let mut buf = Vec::new();
        image::DynamicImage::ImageRgb8(resized)
            .write_to(&mut std::io::Cursor::new(&mut buf), image::ImageFormat::Png)
            .unwrap();
        buf
    }

    fn make_synthetic_pptx(path: &std::path::Path, avatar_bytes: &[u8]) {
        let file = std::fs::File::create(path).unwrap();
        let mut zw = ZipWriter::new(file);
        let opts = SimpleFileOptions::default();
        zw.start_file("docProps/core.xml", opts).unwrap();
        zw.write_all(
            br#"<cp:coreProperties><dc:creator>John Doe</dc:creator></cp:coreProperties>"#,
        )
        .unwrap();
        zw.start_file("docProps/app.xml", opts).unwrap();
        zw.write_all(br#"<Properties><Application>LibreOffice 24.8</Application></Properties>"#)
            .unwrap();
        zw.start_file("ppt/notesSlides/notesSlide1.xml", opts)
            .unwrap();
        zw.write_all(br#"<p:notes><a:t>Speaker note: johndoe@example.org</a:t></p:notes>"#)
            .unwrap();
        zw.start_file("ppt/slides/_rels/slide1.xml.rels", opts)
            .unwrap();
        zw.write_all(
            br#"<Relationships><Relationship Target="https://johndoe.example/deck"/></Relationships>"#,
        )
        .unwrap();
        zw.start_file("ppt/media/image1.png", opts).unwrap();
        zw.write_all(avatar_bytes).unwrap();
        zw.finish().unwrap();
    }

    #[test]
    fn test_default_42_rules_and_sync_guard() {
        let rules = load_default_site_rules().unwrap();
        assert_eq!(rules.sites.len(), 42);
        assert_eq!(
            normalize_username("John.Doe ", &["lower".into(), "strip_dots".into()]),
            "johndoe"
        );
    }

    #[tokio::test]
    async fn test_fetch_rules_requires_confirm_flag() {
        let client = SafeHttpClient::for_local_mock_tests().unwrap();
        let res = fetch_and_validate_rules("https://example.org/rules.json", &client, false).await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn test_breach_stub_skips_without_env_vars() {
        let mod_stub = BreachFlagStubModule;
        let ent = Entity::new(EntityType::Email, "johndoe@example.org", 0);
        let cfg = ScanConfig::new(vec![ent.clone()]);
        let ctx = ScanContext::new(cfg, None, None);
        let obs = mod_stub.run(&ent, &ctx).await;
        assert_eq!(obs[0].verdict, Verdict::Skipped);
    }

    #[test]
    fn test_deep_pptx_extraction_and_zip_traversal_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let pptx = dir.path().join("demo.pptx");
        let av = make_avatar(128);
        make_synthetic_pptx(&pptx, &av);
        let sig = parse_ooxml_file(&pptx).unwrap();
        assert!(sig.authors.contains("John Doe"));
        assert_eq!(sig.creator_tool.as_deref(), Some("LibreOffice 24.8"));
        assert!(sig
            .emails
            .iter()
            .any(|(e, loc)| e == "johndoe@example.org" && loc.contains("notesSlide1")));
        assert!(sig
            .urls
            .iter()
            .any(|(u, loc)| u == "https://johndoe.example/deck" && loc.starts_with("hyperlink:")));
        assert_eq!(sig.avatar_hashes.len(), 1);

        // Path traversal entry inside zip must be rejected.
        let evil = dir.path().join("evil.pptx");
        let file = std::fs::File::create(&evil).unwrap();
        let mut zw = ZipWriter::new(file);
        zw.start_file("../escape.xml", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"<x/>").unwrap();
        zw.finish().unwrap();
        assert!(parse_ooxml_file(&evil).is_err());
    }

    #[test]
    fn test_dhash_links_resized_avatars_across_aliases() {
        let h1 = compute_dhash(&make_avatar(128)).unwrap();
        let h2 = compute_dhash(&make_avatar(64)).unwrap();
        assert!(hamming_distance(&h1, &h2).unwrap() <= 4);

        let mut o1 = prism_core::Observation::new(
            "s",
            "avatar_hash",
            "ent_alice",
            EntityType::AvatarHash,
            &h1,
            Verdict::Confirmed,
            0.95,
            "ok",
        );
        let o2 = prism_core::Observation::new(
            "s",
            "avatar_hash",
            "ent_alt",
            EntityType::AvatarHash,
            &h2,
            Verdict::Confirmed,
            0.95,
            "ok",
        );
        o1.evidence.matched_marker = Some("dhash".into());
        let edges = find_similar_avatars(&[o1, o2], 8);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].relation, prism_core::EdgeRelation::SharesAvatar);
    }

    #[test]
    fn test_variants_and_html_metadata() {
        let vars = generate_variants("John Doe", 6);
        assert!(!vars.is_empty() && vars.len() <= 6);
        let exact_u = generate_variants("johndoe", 6);
        assert!(!exact_u.iter().any(|v| v.eq_ignore_ascii_case("johndoe")));
        let dorks = build_manual_dork_links("johndoe");
        assert_eq!(dorks.len(), 3);

        let sanitized = prism_core::sanitize_display_path("/tmp/.tmpAbC123/team_brief.pptx");
        assert_eq!(sanitized, "team_brief.pptx");

        let meta = parse_html_metadata(
            r#"<title>John Doe</title><a rel="me" href="https://gitcode.example/johndoe">GC</a><a href="mailto:johndoe@example.org">M</a>"#,
        );
        assert_eq!(meta.title.as_deref(), Some("John Doe"));
        assert_eq!(meta.rel_me_links, vec!["https://gitcode.example/johndoe"]);
        assert_eq!(meta.mailto_emails, vec!["johndoe@example.org"]);
    }
}
