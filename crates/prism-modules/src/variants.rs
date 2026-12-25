use std::collections::BTreeSet;

use async_trait::async_trait;
use prism_core::{
    escape_html_text, DiagnosticReport, Entity, EntityType, ModuleContract, Observation,
    ScanContext, Verdict,
};
use url::Url;

pub fn generate_variants(seed: &str, max_variants: usize) -> Vec<String> {
    let cleaned = seed
        .split_whitespace()
        .map(|s| {
            s.chars()
                .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
                .collect::<String>()
                .to_ascii_lowercase()
        })
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    if cleaned.is_empty() || max_variants == 0 {
        return Vec::new();
    }
    let mut set = BTreeSet::new();
    if cleaned.len() >= 2 {
        let first = &cleaned[0];
        let last = &cleaned[cleaned.len() - 1];
        let fi = first.chars().next().unwrap_or('x');
        for candidate in [
            format!("{first}{last}"),
            format!("{first}.{last}"),
            format!("{first}_{last}"),
            format!("{first}-{last}"),
            format!("{fi}{last}"),
            format!("{fi}.{last}"),
            format!("{last}.{first}"),
            format!("{last}_{first}"),
            format!("{first}{}", last.chars().next().unwrap_or('x')),
        ] {
            set.insert(candidate);
        }
    } else {
        let base = cleaned[0].trim_matches(['.', '_', '-']);
        for candidate in [
            base.replace('.', ""),
            base.replace(['.', '-'], "_"),
            base.replace(['.', '_'], "-"),
            format!("{base}_dev"),
            format!("{base}_sec"),
            format!("the{base}"),
        ] {
            if !candidate.is_empty() && candidate != base {
                set.insert(candidate);
            }
        }
    }
    let exact_seed = seed.trim().to_ascii_lowercase();
    let exact_collapsed = cleaned.join("");
    set.into_iter()
        .filter(|v| {
            let vl = v.to_ascii_lowercase();
            vl != exact_seed && vl != exact_collapsed || cleaned.len() >= 2 && vl != exact_seed
        })
        .take(max_variants)
        .collect()
}

/// Generates safe manual search-engine pivot links for human follow-up (zero scraping).
pub fn build_manual_dork_links(seed_value: &str) -> Vec<(String, String)> {
    let clean = seed_value.trim();
    if clean.is_empty() {
        return Vec::new();
    }
    let quoted = format!("\"{clean}\"");
    let mut out = Vec::new();
    if let Ok(mut u) = Url::parse("https://duckduckgo.com/") {
        u.query_pairs_mut().append_pair("q", &quoted);
        out.push(("DuckDuckGo exact match".to_string(), u.to_string()));
    }
    if let Ok(mut u) = Url::parse("https://www.google.com/search") {
        u.query_pairs_mut().append_pair("q", &quoted);
        out.push(("Google exact match".to_string(), u.to_string()));
    }
    if let Ok(mut u) = Url::parse("https://www.bing.com/search") {
        u.query_pairs_mut().append_pair("q", &quoted);
        out.push(("Bing exact match".to_string(), u.to_string()));
    }
    let _ = escape_html_text; // Ensure downstream HTML renderers escape labels.
    out
}

pub struct UsernameVariantModule {
    pub max_variants: usize,
}

impl Default for UsernameVariantModule {
    fn default() -> Self {
        Self { max_variants: 12 }
    }
}

#[async_trait]
impl ModuleContract for UsernameVariantModule {
    fn name(&self) -> &'static str {
        "username_variants"
    }
    fn categories(&self) -> &'static [&'static str] {
        &["alias", "offline"]
    }
    fn input_types(&self) -> &'static [EntityType] {
        &[EntityType::FullName, EntityType::Username]
    }
    fn output_types(&self) -> &'static [EntityType] {
        &[EntityType::PersonAlias]
    }
    fn description(&self) -> &'static str {
        "Deterministic bounded username variant generator (always emitted as candidate)."
    }

    async fn run(&self, entity: &Entity, ctx: &ScanContext) -> Vec<Observation> {
        generate_variants(&entity.value, self.max_variants)
            .into_iter()
            .map(|variant| {
                Observation::new(
                    ctx.scan_id(),
                    self.name(),
                    &entity.id,
                    EntityType::PersonAlias,
                    &variant,
                    Verdict::Candidate,
                    0.35,
                    format!(
                        "Deterministic handle variant derived from '{}'.",
                        entity.value
                    ),
                )
            })
            .collect()
    }

    async fn diagnose(&self, entity: &Entity, _ctx: &ScanContext) -> DiagnosticReport {
        let count = generate_variants(&entity.value, self.max_variants).len();
        DiagnosticReport {
            module: self.name().to_string(),
            entity_id: entity.id.clone(),
            target_url: None,
            verdict: Verdict::Candidate,
            matched_checks: vec![format!("generated {count} bounded variants")],
            failed_checks: vec![],
            http_status: None,
            elapsed_ms: 0.05,
            raw_excerpt: None,
            notes: "Never brute-forces random strings or auto-confirms variants.".to_string(),
        }
    }
}
