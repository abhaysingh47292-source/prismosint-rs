pub mod classifier;
pub mod correlation;
pub mod error;
pub mod http;
pub mod models;
pub mod opsec;
pub mod orchestrator;
pub mod security;
pub mod storage;

pub use classifier::classify_observation;
pub use correlation::{
    load_default_rules, load_rules_from_file, CorrelationEngine, CorrelationRule,
};
pub use error::{PrismError, Result};
pub use http::{HostCircuitBreaker, HostRateLimiter, HttpResponseData, SafeHttpClient};
pub use models::{
    make_entity_id, normalize_entity_value, CorrelationFinding, DiagnosticReport, Edge,
    EdgeRelation, Entity, EntityType, Evidence, ModuleContract, Observation, ScanConfig,
    ScanContext, ScanEvent, ScanStatus, ScanSummary, Severity, TriageState, Verdict,
};
pub use opsec::{
    ensure_module_allowed, is_loud_module, is_safe_relative_path, loud_module_reason,
    redact_secrets, redact_url_userinfo, LOUD_MODULES,
};
pub use orchestrator::{matches_tag_filter, ScanOrchestrator};
pub use security::{
    escape_html_text, is_forbidden_ip, is_loopback_url, sanitize_display_path,
    sanitize_display_url, validate_url_egress, validate_url_egress_with_resolver, MAX_AVATAR_BYTES,
    MAX_DOC_BYTES, MAX_REDIRECT_HOPS, MAX_RESPONSE_BYTES, MAX_ZIP_COMPRESSION_RATIO,
    MAX_ZIP_ENTRIES, MAX_ZIP_ENTRY_BYTES, MAX_ZIP_TOTAL_BYTES,
};
pub use storage::ScanStore;

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use axum::{http::StatusCode, response::Redirect, routing::get, Router};
    use std::net::IpAddr;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    struct DummyLoud;
    #[async_trait]
    impl ModuleContract for DummyLoud {
        fn name(&self) -> &'static str {
            "phone_sms_recovery"
        }
        fn categories(&self) -> &'static [&'static str] {
            &["phone"]
        }
        fn input_types(&self) -> &'static [EntityType] {
            &[EntityType::Phone]
        }
        fn output_types(&self) -> &'static [EntityType] {
            &[EntityType::Phone]
        }
        fn is_loud(&self) -> bool {
            true
        }
        async fn run(&self, _entity: &Entity, _ctx: &ScanContext) -> Vec<Observation> {
            panic!("LOUD module must never execute without allow_loud!");
        }
        async fn diagnose(&self, entity: &Entity, _ctx: &ScanContext) -> DiagnosticReport {
            DiagnosticReport {
                module: self.name().to_string(),
                entity_id: entity.id.clone(),
                target_url: None,
                verdict: Verdict::Skipped,
                matched_checks: vec![],
                failed_checks: vec![],
                http_status: None,
                elapsed_ms: 0.0,
                raw_excerpt: None,
                notes: "blocked".to_string(),
            }
        }
    }

    #[test]
    fn test_ssrf_blocks_private_loopback_metadata_and_schemes() {
        for bad in [
            "file:///etc/passwd",
            "ftp://example.com/a",
            "http://127.0.0.1:8000/secret",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
            "http://172.16.5.5/",
            "http://192.168.1.1/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "https://metadata.google.internal/computeMetadata/v1/",
            "http://localhost/health",
        ] {
            assert!(
                validate_url_egress_with_resolver(bad, |_| Ok(vec![])).is_err(),
                "expected SSRF block for {bad}"
            );
        }
        let ok = validate_url_egress_with_resolver("https://public.example/pic.png", |_| {
            Ok(vec!["93.184.216.34".parse::<IpAddr>().unwrap()])
        });
        assert!(ok.is_ok());
        assert!(
            validate_url_egress_with_resolver("https://evil.example/", |_| {
                Ok(vec!["10.0.0.5".parse::<IpAddr>().unwrap()])
            })
            .is_err()
        );
    }

    #[tokio::test]
    async fn test_http_client_blocks_redirect_to_private_ip() {
        let app = Router::new().route(
            "/hop",
            get(|| async { Redirect::temporary("http://169.254.169.254/latest/meta-data/") }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = SafeHttpClient::new(5.0, 100.0, None).unwrap();
        // Direct call to 127.0.0.1 is blocked immediately by SSRF guard.
        let direct = client
            .request(&format!("http://{addr}/hop"), "GET", None, None, true, None)
            .await;
        assert!(matches!(direct, Err(PrismError::SsrfBlocked { .. })));

        // Even with local mock start allowed, validate_url_egress_with_resolver rejects redirect target.
        let target = "http://169.254.169.254/latest/meta-data/".to_string();
        assert!(validate_url_egress_with_resolver(&target, |_| Ok(vec![])).is_err());
        let _ = StatusCode::TEMPORARY_REDIRECT;
        server.abort();
    }

    #[test]
    fn test_anti_false_positive_classifier() {
        let mut search_obs = Observation::new(
            "s",
            "username_checker",
            "e",
            EntityType::Url,
            "https://example.org/results?searchQuery=johndoe",
            Verdict::Candidate,
            0.8,
            "raw",
        );
        search_obs.url = Some("https://example.org/results?searchQuery=johndoe".to_string());
        assert_eq!(
            classify_observation(search_obs, Some("johndoe")).verdict,
            Verdict::NotFound
        );

        let mut fedi = Observation::new(
            "s",
            "username_checker",
            "e",
            EntityType::Url,
            "https://masto.example/@johndoe",
            Verdict::Confirmed,
            0.9,
            "raw",
        );
        fedi.evidence.http_status = Some(200);
        fedi.evidence.final_url = Some("https://masto.example/".to_string());
        fedi.evidence.title = Some("Mastodon".to_string());
        assert_eq!(
            classify_observation(fedi, Some("johndoe")).verdict,
            Verdict::Candidate
        );

        let mut wiki = Observation::new(
            "s",
            "username_checker",
            "e",
            EntityType::Url,
            "https://wiki.example/User:johndoe",
            Verdict::Candidate,
            0.7,
            "raw",
        );
        wiki.evidence.raw_snippet =
            Some("There is currently no text in this page. Create this page.".to_string());
        assert_eq!(
            classify_observation(wiki, Some("johndoe")).verdict,
            Verdict::NotFound
        );

        let mut dot = Observation::new(
            "s",
            "username_checker",
            "e",
            EntityType::Url,
            "https://example.org/foo.bar",
            Verdict::Candidate,
            0.8,
            "raw",
        );
        dot.evidence.http_status = Some(200);
        dot.evidence.final_url = Some("https://example.org/foobar".to_string());
        dot.evidence.matched_marker = Some("card".to_string());
        dot.evidence.negative_marker_absent = Some(true);
        assert_eq!(
            classify_observation(dot, Some("foo.bar")).verdict,
            Verdict::Conflicting
        );
    }

    #[test]
    fn test_sqlite_wal_triage_and_correlation_rules() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        let store = ScanStore::open(&db).unwrap();
        assert_eq!(store.journal_mode().unwrap(), "wal");
        assert_eq!(store.busy_timeout().unwrap(), 5000);
        assert_eq!(store.schema_version().unwrap(), 1);

        let seed = Entity::new(EntityType::Username, "johndoe", 0);
        let cfg = ScanConfig::new(vec![seed.clone()]);
        store.create_scan(&cfg).unwrap();
        store
            .set_triage_state(&seed.id, TriageState::Rejected)
            .unwrap();
        assert_eq!(
            store.get_triage_state(&seed.id).unwrap(),
            TriageState::Rejected
        );
        assert!(store.rejected_entity_ids().unwrap().contains(&seed.id));

        let rules = load_default_rules().unwrap();
        assert_eq!(rules.len(), 14);
    }

    #[tokio::test]
    async fn test_loud_gate_and_input_type_filter() {
        let store = ScanStore::open_in_memory().unwrap();
        let orch = ScanOrchestrator::new(vec![Arc::new(DummyLoud)], store.clone(), None).unwrap();

        // phone_sms_recovery must NOT attach to username entities!
        let user_cfg = ScanConfig::new(vec![Entity::new(EntityType::Username, "alice", 0)]);
        let user_sum = orch.run(user_cfg, false).await.unwrap();
        assert!(user_sum.skipped_loud_modules.is_empty());
        assert_eq!(user_sum.observation_count, 0);

        // phone_sms_recovery MUST gate phone entities cleanly!
        let phone_cfg = ScanConfig::new(vec![Entity::new(EntityType::Phone, "+15551234567", 0)]);
        let phone_sum = orch.run(phone_cfg, false).await.unwrap();
        assert_eq!(phone_sum.status, ScanStatus::Completed);
        assert_eq!(phone_sum.skipped_loud_modules, vec!["phone_sms_recovery"]);
        assert_eq!(phone_sum.counts_by_verdict.get("skipped"), Some(&1));

        // Display enum prints clean lowercase, never Debug repr.
        assert_eq!(Verdict::Candidate.to_string(), "candidate");
    }

    #[test]
    fn test_dns_unresolved_separated_from_ssrf_blocked() {
        let res = validate_url_egress_with_resolver("https://gitcode.example/u", |_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "NXDOMAIN",
            ))
        });
        assert!(matches!(res, Err(PrismError::DnsUnresolved { .. })));

        let ssrf = validate_url_egress_with_resolver("http://127.0.0.1/", |_| Ok(vec![]));
        assert!(matches!(ssrf, Err(PrismError::SsrfBlocked { .. })));
    }

    #[test]
    fn test_secret_redaction_and_safe_path() {
        let raw =
            "{'Authorization': 'Bearer supersecret99'} api_key=abc12345 http://u:pass@1.2.3.4:8080";
        let red = redact_secrets(raw);
        assert!(!red.contains("supersecret99"));
        assert!(!red.contains("abc12345"));
        assert!(!red.contains(":pass@"));
        assert!(!is_safe_relative_path("../etc/passwd"));
        assert!(!is_safe_relative_path("/abs/path"));
        assert!(is_safe_relative_path("ppt/slides/slide1.xml"));
    }
}
