use std::collections::BTreeMap;
use std::path::Path;

use async_trait::async_trait;
use once_cell::sync::Lazy;
use prism_core::{
    matches_tag_filter, redact_secrets, sanitize_display_url, DiagnosticReport, Entity, EntityType,
    Evidence, ModuleContract, Observation, PrismError, Result, SafeHttpClient, ScanContext,
    Verdict,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DEFAULT_SITES_JSON: &str = include_str!("../../../rules/sites/default_sites.json");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteRule {
    pub id: String,
    pub name: String,
    pub category: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub country: String,
    pub url: String,
    pub profile_url: Option<String>,
    #[serde(default = "default_method")]
    pub method: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub json_body: Option<Value>,
    pub form_body: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub username_normalize: Vec<String>,
    #[serde(default = "default_expected")]
    pub expected_status: Vec<u16>,
    #[serde(default = "default_absent")]
    pub absent_status: Vec<u16>,
    pub match_marker: Option<String>,
    pub absent_marker: Option<String>,
    #[serde(default)]
    pub marker_is_regex: bool,
    pub json_path: Option<String>,
    pub json_equals: Option<Value>,
    #[serde(default)]
    pub extract: BTreeMap<String, String>,
}

fn default_method() -> String {
    "GET".to_string()
}
fn default_expected() -> Vec<u16> {
    vec![200]
}
fn default_absent() -> Vec<u16> {
    vec![404]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteRuleset {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    #[serde(default)]
    pub description: String,
    pub sites: Vec<SiteRule>,
}

fn default_schema_version() -> String {
    "1.0".to_string()
}

pub fn load_default_site_rules() -> Result<SiteRuleset> {
    validate_ruleset_json(DEFAULT_SITES_JSON)
}

pub fn validate_ruleset_json(raw: &str) -> Result<SiteRuleset> {
    let val: Value = serde_json::from_str(raw)?;
    detect_and_convert_rules(&val)
}

/// Validates PrismOSINT normalized schema, WhatsMyName-style, or Sherlock-style JSON.
pub fn detect_and_convert_rules(val: &Value) -> Result<SiteRuleset> {
    if let Ok(normalized) = serde_json::from_value::<SiteRuleset>(val.clone()) {
        if normalized.sites.is_empty() {
            return Err(PrismError::RuleValidation(
                "ruleset has zero sites".to_string(),
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for site in &normalized.sites {
            if site.id.trim().is_empty()
                || !site.url.contains("{username}")
                    && site.json_body.is_none()
                    && site.form_body.is_none()
            {
                return Err(PrismError::RuleValidation(format!(
                    "invalid rule '{}': missing id or {{username}} placeholder",
                    site.id
                )));
            }
            if !seen.insert(site.id.clone()) {
                return Err(PrismError::RuleValidation(format!(
                    "duplicate rule id '{}'",
                    site.id
                )));
            }
        }
        return Ok(normalized);
    }

    // WhatsMyName-style: { "sites": [ { "name": ..., "uri_check": ..., "e_code": ... } ] }
    if let Some(arr) = val.get("sites").and_then(|v| v.as_array()) {
        let mut sites = Vec::new();
        for item in arr {
            let name = item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let uri = item
                .get("uri_check")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if name.is_empty() || !uri.contains("{account}") {
                continue;
            }
            sites.push(SiteRule {
                id: name.to_ascii_lowercase().replace(' ', "_"),
                name: name.to_string(),
                category: item
                    .get("cat")
                    .and_then(|v| v.as_str())
                    .unwrap_or("social")
                    .to_string(),
                tags: vec!["imported".to_string()],
                country: String::new(),
                url: uri.replace("{account}", "{username}"),
                profile_url: None,
                method: "GET".to_string(),
                headers: BTreeMap::new(),
                json_body: None,
                form_body: None,
                username_normalize: vec![],
                expected_status: vec![
                    item.get("e_code").and_then(|v| v.as_u64()).unwrap_or(200) as u16
                ],
                absent_status: vec![
                    item.get("m_code").and_then(|v| v.as_u64()).unwrap_or(404) as u16
                ],
                match_marker: item
                    .get("e_string")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                absent_marker: item
                    .get("m_string")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                marker_is_regex: false,
                json_path: None,
                json_equals: None,
                extract: BTreeMap::new(),
            });
        }
        if !sites.is_empty() {
            return Ok(SiteRuleset {
                schema_version: "1.0".to_string(),
                description: "Imported WhatsMyName-style ruleset".to_string(),
                sites,
            });
        }
    }

    // Sherlock-style: { "SiteName": { "url": "...{}", "errorType": ... } }
    if let Some(obj) = val.as_object() {
        let mut sites = Vec::new();
        for (name, entry) in obj {
            let Some(url) = entry.get("url").and_then(|v| v.as_str()) else {
                continue;
            };
            if !url.contains("{}") {
                continue;
            }
            sites.push(SiteRule {
                id: name.to_ascii_lowercase().replace(' ', "_"),
                name: name.clone(),
                category: "social".to_string(),
                tags: vec!["imported".to_string()],
                country: String::new(),
                url: url.replace("{}", "{username}"),
                profile_url: None,
                method: "GET".to_string(),
                headers: BTreeMap::new(),
                json_body: None,
                form_body: None,
                username_normalize: vec![],
                expected_status: vec![200],
                absent_status: vec![404],
                match_marker: None,
                absent_marker: entry
                    .get("errorMsg")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                marker_is_regex: false,
                json_path: None,
                json_equals: None,
                extract: BTreeMap::new(),
            });
        }
        if !sites.is_empty() {
            return Ok(SiteRuleset {
                schema_version: "1.0".to_string(),
                description: "Imported Sherlock-style ruleset".to_string(),
                sites,
            });
        }
    }

    Err(PrismError::RuleValidation(
        "unrecognized ruleset JSON format".to_string(),
    ))
}

pub fn import_rules_from_file(
    path: impl AsRef<Path>,
    dry_run: bool,
    output_path: Option<&Path>,
) -> Result<SiteRuleset> {
    let raw = std::fs::read_to_string(path)?;
    let ruleset = validate_ruleset_json(&raw)?;
    if !dry_run {
        if let Some(out) = output_path {
            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(out, serde_json::to_string_pretty(&ruleset)?)?;
        }
    }
    Ok(ruleset)
}

pub async fn fetch_and_validate_rules(
    url: &str,
    client: &SafeHttpClient,
    confirmed: bool,
) -> Result<SiteRuleset> {
    if !confirmed {
        return Err(PrismError::RuleValidation(
            "remote rule fetch is disabled without explicit confirmation flag (--confirm-fetch)"
                .to_string(),
        ));
    }
    let resp = client.request(url, "GET", None, None, true, None).await?;
    validate_ruleset_json(&resp.text())
}

pub fn normalize_username(raw: &str, rules: &[String]) -> String {
    let mut out = raw.trim().to_string();
    for r in rules {
        match r.as_str() {
            "lower" => out = out.to_ascii_lowercase(),
            "strip_dots" => out = out.replace('.', ""),
            "replace_spaces" => out = out.replace(' ', "_"),
            _ => {}
        }
    }
    out
}

fn check_marker(haystack: &str, marker: &str, is_regex: bool) -> bool {
    if is_regex {
        Regex::new(marker)
            .map(|re| re.is_match(haystack))
            .unwrap_or(false)
    } else {
        haystack
            .to_ascii_lowercase()
            .contains(&marker.to_ascii_lowercase())
    }
}

fn lookup_json_path<'a>(val: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = val;
    for part in path.split('.') {
        cur = cur.get(part)?;
    }
    Some(cur)
}

static HREF_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?i)href=["'](https?://[^"']+)["']"#).unwrap());

pub struct UsernameCheckerModule {
    pub rules: Vec<SiteRule>,
    pub dump_response: bool,
}

impl UsernameCheckerModule {
    pub fn default_synthetic() -> Self {
        let rules = load_default_site_rules()
            .map(|rs| rs.sites)
            .unwrap_or_default();
        Self {
            rules,
            dump_response: false,
        }
    }

    pub fn with_rules(rules: Vec<SiteRule>, dump_response: bool) -> Self {
        Self {
            rules,
            dump_response,
        }
    }

    fn filtered_rules(&self, expr: Option<&str>) -> Vec<&SiteRule> {
        self.rules
            .iter()
            .filter(|r| {
                let tag_refs: Vec<&str> = r.tags.iter().map(String::as_str).collect();
                matches_tag_filter(expr, &r.category, &tag_refs, &r.country)
            })
            .collect()
    }

    async fn check_site(
        &self,
        rule: &SiteRule,
        username: &str,
        entity: &Entity,
        ctx: &ScanContext,
    ) -> Observation {
        let norm = normalize_username(username, &rule.username_normalize);
        let req_url = rule.url.replace("{username}", &norm);
        let profile_url = rule
            .profile_url
            .as_deref()
            .unwrap_or(&rule.url)
            .replace("{username}", &norm);

        let body_bytes = if let Some(jb) = &rule.json_body {
            let txt = serde_json::to_string(jb)
                .unwrap_or_default()
                .replace("{username}", &norm);
            Some(txt.into_bytes())
        } else if let Some(fb) = &rule.form_body {
            let encoded = fb
                .iter()
                .map(|(k, v)| format!("{k}={}", v.replace("{username}", &norm)))
                .collect::<Vec<_>>()
                .join("&");
            Some(encoded.into_bytes())
        } else {
            None
        };

        let mut hdrs = rule.headers.clone();
        if rule.json_body.is_some() {
            hdrs.entry("Content-Type".to_string())
                .or_insert_with(|| "application/json".to_string());
        } else if rule.form_body.is_some() {
            hdrs.entry("Content-Type".to_string())
                .or_insert_with(|| "application/x-www-form-urlencoded".to_string());
        }

        match ctx
            .fetch(&req_url, &rule.method, Some(&hdrs), body_bytes, None)
            .await
        {
            Ok(resp) => {
                let text = resp.text();
                let mut obs = Observation::new(
                    ctx.scan_id(),
                    self.name(),
                    &entity.id,
                    EntityType::Url,
                    &profile_url,
                    Verdict::NotFound,
                    0.0,
                    format!("{} returned HTTP {}", rule.name, resp.status_code),
                );
                obs.url = sanitize_display_url(&profile_url);
                obs.evidence.http_status = Some(resp.status_code);
                obs.evidence.final_url = sanitize_display_url(&resp.url);
                if self.dump_response {
                    let snippet = redact_secrets(&text);
                    obs.evidence.raw_snippet = Some(snippet.chars().take(1200).collect());
                }

                if resp.status_code == 429 {
                    obs.verdict = Verdict::RateLimited;
                    obs.diagnostic_reason = format!("{}: HTTP 429 rate limited", rule.name);
                    return obs;
                }
                if matches!(resp.status_code, 401 | 403 | 405 | 451) {
                    obs.verdict = Verdict::Blocked;
                    obs.diagnostic_reason = format!(
                        "{}: HTTP {} blocked/method refused",
                        rule.name, resp.status_code
                    );
                    return obs;
                }
                if rule.absent_status.contains(&resp.status_code) {
                    obs.verdict = Verdict::NotFound;
                    return obs;
                }

                let absent_hit = rule
                    .absent_marker
                    .as_deref()
                    .map(|m| check_marker(&text, m, rule.marker_is_regex))
                    .unwrap_or(false);
                if absent_hit {
                    obs.verdict = Verdict::NotFound;
                    obs.evidence.negative_marker_absent = Some(false);
                    obs.diagnostic_reason = format!("{}: negative marker present", rule.name);
                    return obs;
                }

                let positive_hit = rule
                    .match_marker
                    .as_deref()
                    .map(|m| check_marker(&text, m, rule.marker_is_regex))
                    .unwrap_or(false);

                let json_ok =
                    if let (Some(jp), Some(expected)) = (&rule.json_path, &rule.json_equals) {
                        serde_json::from_str::<Value>(&text)
                            .ok()
                            .and_then(|v| lookup_json_path(&v, jp).cloned())
                            .map(|actual| &actual == expected)
                            .unwrap_or(false)
                    } else {
                        true
                    };

                if rule.expected_status.contains(&resp.status_code) && positive_hit && json_ok {
                    obs.verdict = Verdict::Candidate;
                    obs.confidence_score = 0.72;
                    obs.evidence.matched_marker = rule.match_marker.clone();
                    obs.evidence.negative_marker_absent = Some(rule.absent_marker.is_some());
                    obs.diagnostic_reason = format!(
                        "{}: matched positive marker (HTTP {})",
                        rule.name, resp.status_code
                    );
                    for (field, pattern) in &rule.extract {
                        if let Ok(re) = Regex::new(pattern) {
                            if let Some(cap) = re.captures(&text).and_then(|c| c.get(1)) {
                                let val = cap.as_str().trim().to_string();
                                match field.as_str() {
                                    "title" => obs.evidence.title = Some(val),
                                    "display_name" => obs.evidence.display_name = Some(val),
                                    "bio" => obs.evidence.bio = Some(val),
                                    "avatar_url" => {
                                        obs.evidence.avatar_url = sanitize_display_url(&val)
                                    }
                                    _ => {
                                        obs.evidence
                                            .metadata
                                            .insert(field.clone(), Value::String(val));
                                    }
                                }
                            }
                        }
                    }
                    for cap in HREF_RE.captures_iter(&text).take(10) {
                        if let Some(link) = sanitize_display_url(&cap[1]) {
                            if !obs.evidence.extracted_links.contains(&link) {
                                obs.evidence.extracted_links.push(link);
                            }
                        }
                    }
                } else if rule.expected_status.contains(&resp.status_code) {
                    obs.verdict = Verdict::Candidate;
                    obs.confidence_score = 0.25;
                    obs.diagnostic_reason = format!(
                        "{}: HTTP {} without full dual-state signature",
                        rule.name, resp.status_code
                    );
                }
                obs
            }
            Err(PrismError::DnsUnresolved { reason, .. }) => Observation::new(
                ctx.scan_id(),
                self.name(),
                &entity.id,
                EntityType::Url,
                &profile_url,
                Verdict::NotFound,
                0.0,
                format!("{}: dns_unresolved ({reason})", rule.name),
            ),
            Err(PrismError::SsrfBlocked { reason, .. }) => Observation::new(
                ctx.scan_id(),
                self.name(),
                &entity.id,
                EntityType::Url,
                &profile_url,
                Verdict::Blocked,
                0.0,
                format!("{}: SSRF blocked ({reason})", rule.name),
            ),
            Err(err) => Observation::new(
                ctx.scan_id(),
                self.name(),
                &entity.id,
                EntityType::Url,
                &profile_url,
                Verdict::Error,
                0.0,
                format!("{}: {}", rule.name, redact_secrets(&err.to_string())),
            ),
        }
    }
}

#[async_trait]
impl ModuleContract for UsernameCheckerModule {
    fn name(&self) -> &'static str {
        "username_checker"
    }
    fn categories(&self) -> &'static [&'static str] {
        &["social", "dev", "forum", "media", "blog"]
    }
    fn input_types(&self) -> &'static [EntityType] {
        &[EntityType::Username]
    }
    fn output_types(&self) -> &'static [EntityType] {
        &[EntityType::Url, EntityType::AvatarHash]
    }
    fn description(&self) -> &'static str {
        "Clean-room rule-based username checker (42 synthetic .example rules; GET/POST + dual-state)."
    }
    async fn run(&self, entity: &Entity, ctx: &ScanContext) -> Vec<Observation> {
        let mut out = Vec::new();
        for rule in self.filtered_rules(ctx.config.category_filter.as_deref()) {
            out.push(self.check_site(rule, &entity.value, entity, ctx).await);
        }
        out
    }
    async fn diagnose(&self, entity: &Entity, ctx: &ScanContext) -> DiagnosticReport {
        let selected = self.filtered_rules(ctx.config.category_filter.as_deref());
        DiagnosticReport {
            module: self.name().to_string(),
            entity_id: entity.id.clone(),
            target_url: selected
                .first()
                .map(|r| r.url.replace("{username}", &entity.value)),
            verdict: Verdict::Skipped,
            matched_checks: vec![format!("{} site rules match active filter", selected.len())],
            failed_checks: vec![],
            http_status: None,
            elapsed_ms: 0.0,
            raw_excerpt: None,
            notes: "Dry diagnostic using local ruleset only (zero live target calls).".to_string(),
        }
    }
}

pub fn make_evidence_url(url: &str, marker: &str) -> Evidence {
    Evidence {
        matched_marker: Some(marker.to_string()),
        negative_marker_absent: Some(true),
        final_url: sanitize_display_url(url),
        ..Default::default()
    }
}
