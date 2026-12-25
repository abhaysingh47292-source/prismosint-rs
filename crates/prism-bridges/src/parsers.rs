use once_cell::sync::Lazy;
use prism_core::{redact_secrets, sanitize_display_url, EntityType, Observation, Verdict};
use regex::Regex;
use serde_json::Value;

static ANSI_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\x1b\[[0-9;]*[A-Za-z]").unwrap());
static PROGRESS_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?m)^.*\d+%\|[█▉▊▋▌▍▎▏#=\- ]+\|.*$").unwrap());
static URL_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r#"https?://[^\s"'<>|,)\]]+"#).unwrap());

const NOISE_MARKERS: &[&str] = &[
    "osintsearch",
    "proxy-seller",
    "rapidproxy",
    "user-scanner.app",
    "github.com/soxoj/maigret",
    "maigret.readthedocs.io",
    "github.com/sherlock-project",
    "pypi.org/project",
    "schema.org",
];

fn strip_ansi_and_progress(raw: &str) -> String {
    let no_ansi = ANSI_RE.replace_all(raw, "");
    PROGRESS_RE.replace_all(&no_ansi, "").into_owned()
}

pub fn clean_cli_output(raw: &str) -> String {
    strip_ansi_and_progress(raw)
        .lines()
        .filter(|line| !is_noise_url(line))
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_noise_url(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    NOISE_MARKERS.iter().any(|m| low.contains(m))
}

fn make_url_obs(
    scan_id: &str,
    module: &str,
    tool: &str,
    entity_id: &str,
    url: &str,
    verdict: Verdict,
    reason: &str,
) -> Option<Observation> {
    if is_noise_url(url) {
        return None;
    }
    let clean = sanitize_display_url(url)?;
    let mut obs = Observation::new(
        scan_id,
        module,
        entity_id,
        EntityType::Url,
        &clean,
        verdict,
        match verdict {
            Verdict::Confirmed => 0.85,
            Verdict::Candidate => 0.65,
            _ => 0.0,
        },
        redact_secrets(reason),
    );
    obs.source_tool = tool.to_string();
    obs.url = Some(clean.clone());
    obs.evidence.final_url = Some(clean);
    Some(obs)
}

fn extract_json_candidate(raw: &str) -> Option<Value> {
    let cleaned = strip_ansi_and_progress(raw);
    let trimmed_all = cleaned.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed_all) {
        return Some(v);
    }
    let first_obj = cleaned.find('{');
    let first_arr = cleaned.find('[');
    if let Some(start) = match (first_obj, first_arr) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    } {
        let slice = &cleaned[start..];
        if let Ok(v) = serde_json::from_str::<Value>(slice) {
            return Some(v);
        }
        let end = if slice.starts_with('{') {
            slice.rfind('}')
        } else {
            slice.rfind(']')
        };
        if let Some(e) = end {
            if let Ok(v) = serde_json::from_str::<Value>(&slice[..=e]) {
                return Some(v);
            }
        }
    }
    // Fallback for single-line NDJSON payloads.
    for line in cleaned.lines() {
        let trimmed = line.trim();
        if (trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']'))
        {
            if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                return Some(v);
            }
        }
    }
    None
}

fn classify_status_text(status: &str) -> Verdict {
    let low = status.trim().to_ascii_lowercase();
    if low.contains("429") || low.contains("rate") {
        Verdict::RateLimited
    } else if low.contains("405")
        || low.contains("403")
        || low.contains("waf")
        || low.contains("blocked")
        || low.contains("cloudflare")
    {
        Verdict::Blocked
    } else if low.contains("not_found")
        || low.contains("not found")
        || low.contains("not registered")
        || low.contains("available")
        || low == "missing"
    {
        Verdict::NotFound
    } else if low.contains("error") || low.contains("timeout") || low.contains("fail") {
        Verdict::Error
    } else if low.contains("skip") {
        Verdict::Skipped
    } else {
        Verdict::Candidate
    }
}

struct ParseCtx<'a> {
    scan_id: &'a str,
    module: &'a str,
    tool: &'a str,
    entity_id: &'a str,
    fallback_val: &'a str,
}

fn push_structured_record(
    out: &mut Vec<Observation>,
    ctx: &ParseCtx<'_>,
    obj: &serde_json::Map<String, Value>,
    default_site: Option<&str>,
) {
    let scan_id = ctx.scan_id;
    let module = ctx.module;
    let tool = ctx.tool;
    let entity_id = ctx.entity_id;
    let fallback_val = ctx.fallback_val;
    let status_val = obj
        .get("status")
        .and_then(|v| {
            if let Some(s) = v.as_str() {
                Some(s.to_string())
            } else if let Some(inner) = v.as_object() {
                inner
                    .get("status")
                    .and_then(|x| x.as_str())
                    .map(str::to_string)
            } else {
                None
            }
        })
        .or_else(|| {
            obj.get("found")
                .and_then(|v| v.as_bool())
                .map(|b| if b { "found" } else { "not_found" }.to_string())
        })
        .or_else(|| {
            obj.get("exists")
                .and_then(|v| v.as_bool())
                .map(|b| if b { "exists" } else { "not_found" }.to_string())
        })
        .or_else(|| {
            obj.get("registered")
                .and_then(|v| v.as_bool())
                .map(|b| if b { "registered" } else { "not_found" }.to_string())
        })
        .unwrap_or_else(|| "found".to_string());

    let verdict = classify_status_text(&status_val);
    if verdict == Verdict::NotFound {
        return;
    }

    let site = obj
        .get("site")
        .or_else(|| obj.get("platform"))
        .or_else(|| obj.get("name"))
        .or_else(|| obj.get("module"))
        .and_then(|v| v.as_str())
        .or(default_site)
        .unwrap_or(tool);

    let url_str = obj
        .get("url_user")
        .or_else(|| obj.get("url"))
        .or_else(|| obj.get("profile_url"))
        .or_else(|| obj.get("link"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());

    let http_status = obj
        .get("http_status")
        .or_else(|| obj.get("status_code"))
        .and_then(|v| v.as_u64())
        .and_then(|n| u16::try_from(n).ok());

    let reason = obj
        .get("reason")
        .or_else(|| obj.get("error"))
        .or_else(|| obj.get("message"))
        .and_then(|v| v.as_str())
        .map(redact_secrets)
        .unwrap_or_else(|| format!("{site}: {status_val} (from {tool})"));

    let mut obs = if let Some(u) = url_str {
        let Some(o) = make_url_obs(scan_id, module, tool, entity_id, u, verdict, &reason) else {
            return;
        };
        o
    } else {
        let mut o = Observation::new(
            scan_id,
            module,
            entity_id,
            if tool == "phonsint" {
                EntityType::Phone
            } else {
                EntityType::MetadataLeak
            },
            fallback_val,
            verdict,
            if verdict == Verdict::Candidate {
                0.65
            } else {
                0.0
            },
            reason,
        );
        o.source_tool = tool.to_string();
        o
    };

    obs.evidence.http_status = http_status;
    if let Some(code) = http_status {
        if code == 405 || code == 403 {
            obs.verdict = Verdict::Blocked;
            obs.confidence_score = 0.0;
        } else if code == 429 {
            obs.verdict = Verdict::RateLimited;
            obs.confidence_score = 0.0;
        }
    }

    let meta_source = obj
        .get("status")
        .and_then(|v| v.as_object())
        .and_then(|m| m.get("ids"))
        .and_then(|v| v.as_object())
        .or(Some(obj));
    if let Some(meta) = meta_source {
        if let Some(dn) = meta
            .get("display_name")
            .or_else(|| meta.get("fullname"))
            .or_else(|| meta.get("full_name"))
            .and_then(|v| v.as_str())
        {
            obs.evidence.display_name = Some(dn.to_string());
        }
        if let Some(bio) = meta
            .get("bio")
            .or_else(|| meta.get("description"))
            .and_then(|v| v.as_str())
        {
            obs.evidence.bio = Some(bio.to_string());
        }
        if let Some(av) = meta
            .get("avatar_url")
            .or_else(|| meta.get("avatar"))
            .or_else(|| meta.get("image"))
            .and_then(|v| v.as_str())
        {
            obs.evidence.avatar_url = sanitize_display_url(av);
        }
        if let Some(rh) = meta
            .get("recovery_hint")
            .or_else(|| meta.get("masked_email"))
            .or_else(|| meta.get("masked_phone"))
            .and_then(|v| v.as_str())
        {
            obs.evidence.recovery_hint = Some(rh.to_string());
        }
    }

    if obs.verdict == Verdict::Candidate {
        obs.evidence.matched_marker = Some(format!("{tool}:{site}"));
    }
    obs.evidence
        .metadata
        .insert("site".to_string(), Value::String(site.to_string()));
    out.push(obs);
}

fn parse_generic_json(
    json: &Value,
    scan_id: &str,
    module: &str,
    tool: &str,
    entity_id: &str,
    fallback_val: &str,
) -> Vec<Observation> {
    let ctx = ParseCtx {
        scan_id,
        module,
        tool,
        entity_id,
        fallback_val,
    };
    let mut out = Vec::new();
    match json {
        Value::Array(items) => {
            for item in items {
                if let Some(obj) = item.as_object() {
                    push_structured_record(&mut out, &ctx, obj, None);
                }
            }
        }
        Value::Object(map) => {
            if let Some(results) = map.get("results").and_then(|v| v.as_array()) {
                for item in results {
                    if let Some(obj) = item.as_object() {
                        push_structured_record(&mut out, &ctx, obj, None);
                    }
                }
                return out;
            }
            if map.contains_key("url") || map.contains_key("status") || map.contains_key("found") {
                push_structured_record(&mut out, &ctx, map, None);
                return out;
            }
            // Maigret simple JSON shape: { "SiteName": { "url_user": ..., "status": { ... } } }
            for (site_name, entry) in map {
                if let Some(obj) = entry.as_object() {
                    push_structured_record(&mut out, &ctx, obj, Some(site_name));
                }
            }
        }
        _ => {}
    }
    out
}

pub fn parse_maigret_output(scan_id: &str, entity_id: &str, raw: &str) -> Vec<Observation> {
    let mut out = if let Some(json) = extract_json_candidate(raw) {
        parse_generic_json(&json, scan_id, "maigret_bridge", "maigret", entity_id, "")
    } else {
        Vec::new()
    };

    let cleaned = clean_cli_output(raw);
    if out.is_empty() {
        for m in URL_RE.find_iter(&cleaned) {
            if let Some(obs) = make_url_obs(
                scan_id,
                "maigret_bridge",
                "maigret",
                entity_id,
                m.as_str(),
                Verdict::Candidate,
                "Normalized from maigret output.",
            ) {
                out.push(obs);
            }
        }
    }

    if cleaned.contains("KeyError:") || cleaned.contains("Traceback (most recent call last)") {
        let excerpt: String = redact_secrets(&cleaned).chars().take(280).collect();
        let mut obs = Observation::new(
            scan_id,
            "maigret_bridge",
            entity_id,
            EntityType::MetadataLeak,
            "maigret upstream traceback",
            Verdict::Error,
            0.0,
            format!("Tolerated upstream maigret error: {excerpt}"),
        );
        obs.source_tool = "maigret".to_string();
        obs.evidence.raw_snippet = Some(excerpt);
        out.push(obs);
    }
    out
}

pub fn parse_user_scanner_output(scan_id: &str, entity_id: &str, raw: &str) -> Vec<Observation> {
    if let Some(json) = extract_json_candidate(raw) {
        let structured = parse_generic_json(
            &json,
            scan_id,
            "user_scanner_bridge",
            "user-scanner",
            entity_id,
            "",
        );
        if !structured.is_empty() {
            return structured;
        }
    }
    let cleaned = clean_cli_output(raw);
    let mut out = Vec::new();
    for line in cleaned.lines() {
        let low = line.to_ascii_lowercase();
        if low.contains("http 405") {
            let mut obs = Observation::new(
                scan_id,
                "user_scanner_bridge",
                entity_id,
                EntityType::Url,
                line.trim(),
                Verdict::Blocked,
                0.0,
                "Upstream returned HTTP 405 (classified as blocked, never not_found).",
            );
            obs.source_tool = "user-scanner".to_string();
            obs.evidence.http_status = Some(405);
            out.push(obs);
            continue;
        }
        for m in URL_RE.find_iter(line) {
            if let Some(obs) = make_url_obs(
                scan_id,
                "user_scanner_bridge",
                "user-scanner",
                entity_id,
                m.as_str(),
                Verdict::Candidate,
                "Normalized from user-scanner output (affiliate footers stripped).",
            ) {
                out.push(obs);
            }
        }
    }
    out
}

pub fn parse_sherlock_output(scan_id: &str, entity_id: &str, raw: &str) -> Vec<Observation> {
    let cleaned = clean_cli_output(raw);
    let mut out = Vec::new();
    for line in cleaned.lines() {
        if line.contains(",Claimed") || line.contains("[+]") {
            let site_label = line
                .split(',')
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('['));
            for m in URL_RE.find_iter(line) {
                let reason = match site_label {
                    Some(site) => format!("{site}: claimed (from sherlock CSV)"),
                    None => "Normalized from sherlock CSV/text output.".to_string(),
                };
                if let Some(mut obs) = make_url_obs(
                    scan_id,
                    "sherlock_bridge",
                    "sherlock",
                    entity_id,
                    m.as_str(),
                    Verdict::Candidate,
                    &reason,
                ) {
                    if let Some(site) = site_label {
                        obs.evidence.matched_marker = Some(format!("sherlock:{site}"));
                        obs.evidence
                            .metadata
                            .insert("site".to_string(), Value::String(site.to_string()));
                    }
                    out.push(obs);
                }
            }
        }
    }
    out
}

pub fn parse_phonsint_output(
    scan_id: &str,
    entity_id: &str,
    phone_seed: &str,
    raw: &str,
) -> Vec<Observation> {
    if let Some(json) = extract_json_candidate(raw) {
        let structured = parse_generic_json(
            &json,
            scan_id,
            "phonsint_bridge",
            "phonsint",
            entity_id,
            phone_seed,
        );
        if !structured.is_empty() {
            return structured;
        }
    }
    let cleaned = clean_cli_output(raw);
    let low = cleaned.to_ascii_lowercase();
    let mut out = Vec::new();
    if low.contains("405") || low.contains("method not allowed") {
        let mut obs = Observation::new(
            scan_id,
            "phonsint_bridge",
            entity_id,
            EntityType::Phone,
            phone_seed,
            Verdict::Blocked,
            0.0,
            "phonsint endpoint returned HTTP 405 Method Not Allowed (classified as blocked).",
        );
        obs.source_tool = "phonsint".to_string();
        obs.evidence.http_status = Some(405);
        out.push(obs);
    }
    for m in URL_RE.find_iter(&cleaned) {
        if let Some(obs) = make_url_obs(
            scan_id,
            "phonsint_bridge",
            "phonsint",
            entity_id,
            m.as_str(),
            Verdict::Candidate,
            "Normalized from phonsint output.",
        ) {
            out.push(obs);
        }
    }
    out
}
