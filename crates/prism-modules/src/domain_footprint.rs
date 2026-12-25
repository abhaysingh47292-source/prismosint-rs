use std::collections::BTreeSet;

use async_trait::async_trait;
use once_cell::sync::Lazy;
use prism_core::{
    sanitize_display_url, DiagnosticReport, Entity, EntityType, ModuleContract, Observation,
    PrismError, ScanContext, Verdict,
};
use regex::Regex;
use serde_json::Value;

static TITLE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?is)<title[^>]*>([^<]+)</title>").unwrap());
static REL_ME_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)<(?:a|link)[^>]+rel=["'][^"']*\bme\b[^"']*["'][^>]+href=["'](https?://[^"']+)["']"#,
    )
    .unwrap()
});
static MAILTO_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)mailto:([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24})"#).unwrap()
});

pub struct HtmlMetadata {
    pub title: Option<String>,
    pub rel_me_links: Vec<String>,
    pub mailto_emails: Vec<String>,
}

pub fn parse_html_metadata(html: &str) -> HtmlMetadata {
    let title = TITLE_RE
        .captures(html)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().to_string())
        .filter(|s| !s.is_empty());
    let mut rel_me_set = BTreeSet::new();
    for cap in REL_ME_RE.captures_iter(html) {
        if let Some(clean) = sanitize_display_url(&cap[1]) {
            rel_me_set.insert(clean);
        }
    }
    let mut mail_set = BTreeSet::new();
    for cap in MAILTO_RE.captures_iter(html) {
        mail_set.insert(cap[1].to_ascii_lowercase());
    }
    HtmlMetadata {
        title,
        rel_me_links: rel_me_set.into_iter().collect(),
        mailto_emails: mail_set.into_iter().collect(),
    }
}

pub fn parse_crtsh_subdomains(json_text: &str, root_domain: &str) -> Vec<String> {
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(json_text) else {
        return Vec::new();
    };
    let root = root_domain.trim().to_ascii_lowercase();
    let mut set = BTreeSet::new();
    for item in items {
        if let Some(name_val) = item.get("name_value").and_then(|v| v.as_str()) {
            for line in name_val.lines() {
                let clean = line.trim().trim_start_matches("*.").to_ascii_lowercase();
                if clean.ends_with(&root) && !clean.is_empty() && clean != root {
                    set.insert(clean);
                }
            }
        }
    }
    set.into_iter().collect()
}

pub struct DomainFootprintModule;

#[async_trait]
impl ModuleContract for DomainFootprintModule {
    fn name(&self) -> &'static str {
        "domain_footprint"
    }
    fn categories(&self) -> &'static [&'static str] {
        &["domain", "passive"]
    }
    fn input_types(&self) -> &'static [EntityType] {
        &[EntityType::Domain]
    }
    fn output_types(&self) -> &'static [EntityType] {
        &[EntityType::Domain, EntityType::Email, EntityType::Url]
    }
    fn description(&self) -> &'static str {
        "Passive HTML metadata (rel=me, mailto, title) and crt.sh CT parser."
    }

    async fn run(&self, entity: &Entity, ctx: &ScanContext) -> Vec<Observation> {
        let domain = entity.normalized_value.clone();
        let url = format!("https://{domain}");
        let mut out = Vec::new();

        match ctx.fetch(&url, "GET", None, None, None).await {
            Ok(resp) => {
                let meta = parse_html_metadata(&resp.text());
                let mut obs = Observation::new(
                    ctx.scan_id(),
                    self.name(),
                    &entity.id,
                    EntityType::Url,
                    &resp.url,
                    Verdict::Candidate,
                    0.75,
                    format!(
                        "Fetched public homepage for '{domain}' (HTTP {}).",
                        resp.status_code
                    ),
                );
                obs.url = sanitize_display_url(&resp.url);
                obs.evidence.http_status = Some(resp.status_code);
                obs.evidence.final_url = sanitize_display_url(&resp.url);
                obs.evidence.title = meta.title;
                obs.evidence.matched_marker = Some("public-homepage".to_string());
                obs.evidence.negative_marker_absent = Some(true);
                obs.evidence.metadata.insert(
                    "rel_me_links".to_string(),
                    Value::Array(
                        meta.rel_me_links
                            .iter()
                            .map(|s| Value::String(s.clone()))
                            .collect(),
                    ),
                );
                obs.evidence.extracted_links = meta.rel_me_links.clone();
                out.push(obs);

                for mail in meta.mailto_emails {
                    let mut m_obs = Observation::new(
                        ctx.scan_id(),
                        self.name(),
                        &entity.id,
                        EntityType::Email,
                        &mail,
                        Verdict::Candidate,
                        0.82,
                        format!("Found public mailto: link on {domain}."),
                    );
                    m_obs.evidence.matched_marker = Some("mailto-link".to_string());
                    m_obs.evidence.negative_marker_absent = Some(true);
                    out.push(m_obs);
                }
            }
            Err(PrismError::SsrfBlocked { reason, .. }) => {
                out.push(Observation::new(
                    ctx.scan_id(),
                    self.name(),
                    &entity.id,
                    EntityType::Domain,
                    &domain,
                    Verdict::Blocked,
                    0.0,
                    format!("SSRF blocked domain fetch: {reason}"),
                ));
            }
            Err(err) => {
                out.push(Observation::new(
                    ctx.scan_id(),
                    self.name(),
                    &entity.id,
                    EntityType::Domain,
                    &domain,
                    Verdict::Error,
                    0.0,
                    format!("Domain fetch failed: {err}"),
                ));
            }
        }
        out
    }

    async fn diagnose(&self, entity: &Entity, _ctx: &ScanContext) -> DiagnosticReport {
        DiagnosticReport {
            module: self.name().to_string(),
            entity_id: entity.id.clone(),
            target_url: Some(format!("https://{}", entity.normalized_value)),
            verdict: Verdict::Skipped,
            matched_checks: vec![],
            failed_checks: vec![],
            http_status: None,
            elapsed_ms: 0.0,
            raw_excerpt: None,
            notes: "Passive HTTP metadata extractor with strict SSRF guard.".to_string(),
        }
    }
}
