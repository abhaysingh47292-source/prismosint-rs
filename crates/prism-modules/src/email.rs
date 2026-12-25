use async_trait::async_trait;
use once_cell::sync::Lazy;
use prism_core::{
    DiagnosticReport, Entity, EntityType, ModuleContract, Observation, ScanContext, Verdict,
};
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};

static EMAIL_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}$").unwrap());

pub fn is_valid_email(raw: &str) -> bool {
    EMAIL_RE.is_match(raw.trim())
}

pub fn gravatar_hash(email: &str) -> String {
    let norm = email.trim().to_ascii_lowercase();
    hex::encode(Sha256::digest(norm.as_bytes()))
}

pub struct EmailAnalyzerModule;

#[async_trait]
impl ModuleContract for EmailAnalyzerModule {
    fn name(&self) -> &'static str {
        "email_analyzer"
    }
    fn categories(&self) -> &'static [&'static str] {
        &["email", "offline"]
    }
    fn input_types(&self) -> &'static [EntityType] {
        &[EntityType::Email]
    }
    fn output_types(&self) -> &'static [EntityType] {
        &[
            EntityType::Domain,
            EntityType::AvatarHash,
            EntityType::Email,
        ]
    }
    fn description(&self) -> &'static str {
        "Email syntax validator, domain pivot, and offline SHA-256 Gravatar hash builder."
    }

    async fn run(&self, entity: &Entity, ctx: &ScanContext) -> Vec<Observation> {
        let email = entity.value.trim().to_ascii_lowercase();
        if !is_valid_email(&email) {
            return vec![Observation::new(
                ctx.scan_id(),
                self.name(),
                &entity.id,
                EntityType::Email,
                &entity.value,
                Verdict::NotFound,
                0.0,
                "Email failed RFC-style syntax validation.",
            )];
        }
        let domain = email.split('@').nth(1).unwrap_or("").to_string();
        let hash = gravatar_hash(&email);
        let gravatar_url = format!("https://www.gravatar.com/avatar/{hash}?d=404");

        let mut em_obs = Observation::new(
            ctx.scan_id(),
            self.name(),
            &entity.id,
            EntityType::Email,
            &email,
            Verdict::Candidate,
            0.78,
            format!("Valid email syntax; passive Gravatar SHA-256 hash computed for '{email}'."),
        );
        em_obs.evidence.matched_marker = Some("email-syntax-valid".to_string());
        em_obs.evidence.negative_marker_absent = Some(true);
        em_obs.evidence.avatar_url = Some(gravatar_url.clone());
        em_obs
            .evidence
            .metadata
            .insert("gravatar_sha256".to_string(), Value::String(hash));
        em_obs
            .evidence
            .metadata
            .insert("email_domain".to_string(), Value::String(domain.clone()));

        let mut dom_obs = Observation::new(
            ctx.scan_id(),
            self.name(),
            &entity.id,
            EntityType::Domain,
            &domain,
            Verdict::Candidate,
            0.65,
            format!("Extracted domain '{domain}' from email seed."),
        );
        dom_obs.evidence.matched_marker = Some("email-domain-pivot".to_string());

        vec![em_obs, dom_obs]
    }

    async fn diagnose(&self, entity: &Entity, _ctx: &ScanContext) -> DiagnosticReport {
        let valid = is_valid_email(&entity.value);
        DiagnosticReport {
            module: self.name().to_string(),
            entity_id: entity.id.clone(),
            target_url: None,
            verdict: if valid {
                Verdict::Confirmed
            } else {
                Verdict::NotFound
            },
            matched_checks: if valid {
                vec!["syntax valid".to_string()]
            } else {
                vec![]
            },
            failed_checks: if valid {
                vec![]
            } else {
                vec!["invalid email syntax".to_string()]
            },
            http_status: None,
            elapsed_ms: 0.1,
            raw_excerpt: None,
            notes:
                "Offline syntax + Gravatar SHA-256 computation (zero automatic third-party calls)."
                    .to_string(),
        }
    }
}

/// Strictly disabled-by-default breach/infostealer adapter stub.
pub struct BreachFlagStubModule;

#[async_trait]
impl ModuleContract for BreachFlagStubModule {
    fn name(&self) -> &'static str {
        "breach_flag_adapter"
    }
    fn categories(&self) -> &'static [&'static str] {
        &["email", "breach"]
    }
    fn input_types(&self) -> &'static [EntityType] {
        &[EntityType::Email]
    }
    fn output_types(&self) -> &'static [EntityType] {
        &[EntityType::BreachFlag]
    }
    fn requires_api_key(&self) -> bool {
        true
    }
    fn description(&self) -> &'static str {
        "Opt-in .env stub requiring PRISMOSINT_BREACH_API_KEY and PRISMOSINT_ENABLE_BREACH_API=1."
    }

    async fn run(&self, entity: &Entity, ctx: &ScanContext) -> Vec<Observation> {
        let key_present = ctx.get_secret("PRISMOSINT_BREACH_API_KEY").is_some();
        let enabled = ctx.get_secret("PRISMOSINT_ENABLE_BREACH_API") == Some("1");
        if !key_present || !enabled {
            return vec![Observation::new(
                ctx.scan_id(),
                self.name(),
                &entity.id,
                EntityType::BreachFlag,
                &entity.value,
                Verdict::Skipped,
                0.0,
                "Skipped: breach adapter requires both PRISMOSINT_BREACH_API_KEY and PRISMOSINT_ENABLE_BREACH_API=1.",
            )];
        }
        vec![Observation::new(
            ctx.scan_id(),
            self.name(),
            &entity.id,
            EntityType::BreachFlag,
            &entity.value,
            Verdict::Skipped,
            0.0,
            "Stub adapter: external third-party breach calls are intentionally disabled in offline build.",
        )]
    }

    async fn diagnose(&self, entity: &Entity, ctx: &ScanContext) -> DiagnosticReport {
        let key_present = ctx.get_secret("PRISMOSINT_BREACH_API_KEY").is_some();
        let enabled = ctx.get_secret("PRISMOSINT_ENABLE_BREACH_API") == Some("1");
        DiagnosticReport {
            module: self.name().to_string(),
            entity_id: entity.id.clone(),
            target_url: None,
            verdict: Verdict::Skipped,
            matched_checks: if key_present && enabled {
                vec!["env flags present".to_string()]
            } else {
                vec![]
            },
            failed_checks: if key_present && enabled {
                vec![]
            } else {
                vec![
                    "missing PRISMOSINT_BREACH_API_KEY or PRISMOSINT_ENABLE_BREACH_API=1"
                        .to_string(),
                ]
            },
            http_status: None,
            elapsed_ms: 0.0,
            raw_excerpt: None,
            notes: "Never sends emails to third-party APIs automatically.".to_string(),
        }
    }
}
