use once_cell::sync::Lazy;
use regex::Regex;
use url::Url;

use crate::models::{Observation, Verdict};

const SEARCH_PARAMS: &[&str] = &[
    "q",
    "query",
    "search",
    "searchquery",
    "s",
    "keyword",
    "term",
];
const SEARCH_PATHS: &[&str] = &["/search", "/find", "/lookup", "/explore/search"];
const MIN_CONFIRMED_SCORE: f64 = 0.75;

static GENERIC_TITLES: Lazy<Vec<Regex>> = Lazy::new(|| {
    vec![
        Regex::new(r"(?i)^\s*(mastodon|misskey|pleroma|lemmy|pixelfed|peertube)\s*$").unwrap(),
        Regex::new(r"(?i)^\s*(home|welcome|sign in|log in|login|explore|directory)\s*$").unwrap(),
        Regex::new(r"(?i)(decentralized social network|fediverse instance|log in or sign up)")
            .unwrap(),
        Regex::new(r"(?i)^\s*(page not found|user not found|404\b)").unwrap(),
    ]
});

static WIKI_STUBS: Lazy<Vec<Regex>> = Lazy::new(|| {
    vec![
        Regex::new(r"(?i)this page does not exist").unwrap(),
        Regex::new(r"(?i)create this page").unwrap(),
        Regex::new(r"(?i)there is currently no text in this page").unwrap(),
        Regex::new(r"(?i)wikipedia does not have a user page with this exact name").unwrap(),
        Regex::new(r"(?i)you have followed a link to a page that doesn't exist").unwrap(),
        Regex::new(r"(?i)auto-generated stub").unwrap(),
    ]
});

fn looks_like_search_url(url_opt: Option<&str>) -> Option<String> {
    let raw = url_opt?;
    let parsed = Url::parse(raw).ok()?;
    let path_lower = parsed.path().to_ascii_lowercase();
    for marker in SEARCH_PATHS {
        if path_lower.contains(marker) {
            return Some(format!("search path '{marker}'"));
        }
    }
    for (key, _) in parsed.query_pairs() {
        if SEARCH_PARAMS.contains(&key.to_ascii_lowercase().as_str()) {
            return Some(format!("search query parameter '?{key}='"));
        }
    }
    None
}

fn looks_like_wiki_stub(obs: &Observation) -> Option<String> {
    let haystack = [
        obs.evidence.title.as_deref(),
        obs.evidence.bio.as_deref(),
        obs.evidence.raw_snippet.as_deref(),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" ");
    if haystack.is_empty() {
        return None;
    }
    for re in WIKI_STUBS.iter() {
        if re.is_match(&haystack) {
            return Some(format!("matched wiki stub phrase '{}'", re.as_str()));
        }
    }
    None
}

fn looks_like_dot_alias_collision(obs: &Observation, seed_value: Option<&str>) -> Option<String> {
    let seed = seed_value?;
    if !seed.contains('.') {
        return None;
    }
    let final_url = obs.evidence.final_url.as_deref()?;
    let parsed = Url::parse(final_url).ok()?;
    let tail = parsed
        .path_segments()?
        .rfind(|s| !s.is_empty())?
        .trim_start_matches('@')
        .to_ascii_lowercase();
    let collapsed = seed.replace('.', "").to_ascii_lowercase();
    let requested = seed.trim_start_matches('@').to_ascii_lowercase();
    if tail == collapsed && tail != requested {
        return Some(format!(
            "dot-insensitive alias collision: '{seed}' redirected to '{tail}'"
        ));
    }
    None
}

fn looks_like_generic_homepage(obs: &Observation) -> Option<String> {
    let ev = &obs.evidence;
    let has_meta = ev.display_name.is_some() || ev.bio.is_some() || ev.avatar_url.is_some();
    let url_to_check = ev.final_url.as_deref().or(obs.url.as_deref());
    if let Some(raw) = url_to_check {
        if let Ok(parsed) = Url::parse(raw) {
            if parsed.path().trim_matches('/').is_empty() && !has_meta {
                return Some(
                    "resolved to instance root homepage without profile metadata".to_string(),
                );
            }
        }
    }
    if let Some(title) = ev.title.as_deref() {
        let trimmed = title.trim();
        if !trimmed.is_empty() && !has_meta {
            for re in GENERIC_TITLES.iter() {
                if re.is_match(trimmed) {
                    return Some(format!(
                        "generic homepage/instance title '{trimmed}' without profile metadata"
                    ));
                }
            }
        }
    }
    None
}

fn compute_metadata_score(obs: &Observation) -> f64 {
    let ev = &obs.evidence;
    let mut score = 0.30_f64;
    if ev.http_status == Some(200) {
        score += 0.15;
    }
    if ev.matched_marker.is_some() {
        score += 0.20;
    }
    if ev.negative_marker_absent == Some(true) {
        score += 0.15;
    }
    if ev.display_name.is_some() {
        score += 0.08;
    }
    if ev.bio.is_some() {
        score += 0.07;
    }
    if ev.avatar_url.is_some() {
        score += 0.05;
    }
    if !ev.extracted_links.is_empty() {
        score += 0.05;
    }
    if ev.recovery_hint.is_some() {
        score += 0.10;
    }
    (score.min(1.0) * 1000.0).round() / 1000.0
}

pub fn classify_observation(mut obs: Observation, seed_value: Option<&str>) -> Observation {
    if matches!(
        obs.verdict,
        Verdict::NotFound
            | Verdict::RateLimited
            | Verdict::Blocked
            | Verdict::Error
            | Verdict::Skipped
    ) {
        return obs;
    }

    match obs.evidence.http_status {
        Some(429) => {
            obs.verdict = Verdict::RateLimited;
            obs.confidence_score = 0.0;
            obs.diagnostic_reason = "HTTP 429 received; downgraded to rate_limited.".to_string();
            return obs;
        }
        Some(401 | 403 | 405 | 451) => {
            let code = obs.evidence.http_status.unwrap_or_default();
            obs.verdict = Verdict::Blocked;
            obs.confidence_score = 0.0;
            obs.diagnostic_reason =
                format!("HTTP {code} access/method wall; downgraded to blocked.");
            return obs;
        }
        _ => {}
    }

    if let Some(reason) =
        looks_like_search_url(obs.evidence.final_url.as_deref().or(obs.url.as_deref()))
    {
        obs.verdict = Verdict::NotFound;
        obs.confidence_score = obs.confidence_score.min(0.10);
        obs.diagnostic_reason = format!("False positive blocked: {reason}.");
        return obs;
    }

    if let Some(reason) = looks_like_wiki_stub(&obs) {
        obs.verdict = Verdict::NotFound;
        obs.confidence_score = obs.confidence_score.min(0.10);
        obs.diagnostic_reason = format!("False positive blocked: {reason}.");
        return obs;
    }

    if let Some(reason) = looks_like_dot_alias_collision(&obs, seed_value) {
        obs.verdict = Verdict::Conflicting;
        obs.confidence_score = obs.confidence_score.min(0.35);
        obs.diagnostic_reason = format!("Collision flagged: {reason}.");
        return obs;
    }

    if let Some(reason) = looks_like_generic_homepage(&obs) {
        obs.verdict = Verdict::Candidate;
        obs.confidence_score = obs.confidence_score.min(0.25);
        obs.diagnostic_reason = format!("Downgraded to candidate: {reason}.");
        return obs;
    }

    let computed = compute_metadata_score(&obs);
    let final_score = if obs.evidence.matched_marker.is_some() {
        obs.confidence_score.max(computed)
    } else {
        computed
    };
    let dual_state =
        obs.evidence.matched_marker.is_some() && obs.evidence.negative_marker_absent == Some(true);

    if dual_state && final_score >= MIN_CONFIRMED_SCORE {
        obs.verdict = Verdict::Confirmed;
        obs.confidence_score = final_score.min(1.0);
        obs.diagnostic_reason = format!(
            "{} [Verified: dual-state + score {:.2}]",
            obs.diagnostic_reason, obs.confidence_score
        );
    } else if obs.verdict == Verdict::Confirmed && !dual_state {
        obs.verdict = Verdict::Candidate;
        obs.confidence_score = final_score.min(0.72);
        obs.diagnostic_reason = format!(
            "{} [Kept candidate: missing dual-state verification]",
            obs.diagnostic_reason
        );
    } else {
        obs.confidence_score = final_score.min(1.0);
    }
    obs
}
