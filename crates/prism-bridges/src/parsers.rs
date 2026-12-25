use once_cell::sync::Lazy;
use prism_core::{redact_secrets, sanitize_display_url, EntityType, Observation, Verdict};
use regex::Regex;

static ANSI_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\x1b\[[0-9;]*[A-Za-z]").unwrap());
static PROGRESS_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?m)^.*\d+%\|[█▉▊▋▌▍▎▏#=\- ]+\|.*$").unwrap());
static URL_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r#"https?://[^\s"'<>|,]+"#).unwrap());

const SPONSORED_MARKERS: &[&str] = &[
    "osintsearch",
    "proxy-seller",
    "rapidproxy",
    "user-scanner.app",
];

pub fn clean_cli_output(raw: &str) -> String {
    let no_ansi = ANSI_RE.replace_all(raw, "");
    let no_prog = PROGRESS_RE.replace_all(&no_ansi, "");
    no_prog
        .lines()
        .filter(|line| {
            let low = line.to_ascii_lowercase();
            !SPONSORED_MARKERS.iter().any(|m| low.contains(m))
        })
        .collect::<Vec<_>>()
        .join("\n")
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
    let clean = sanitize_display_url(url)?;
    let mut obs = Observation::new(
        scan_id,
        module,
        entity_id,
        EntityType::Url,
        &clean,
        verdict,
        if verdict == Verdict::Candidate {
            0.65
        } else {
            0.0
        },
        redact_secrets(reason),
    );
    obs.source_tool = tool.to_string();
    obs.url = Some(clean.clone());
    obs.evidence.final_url = Some(clean);
    Some(obs)
}

pub fn parse_maigret_output(scan_id: &str, entity_id: &str, raw: &str) -> Vec<Observation> {
    let cleaned = clean_cli_output(raw);
    let mut out = Vec::new();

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
            for m in URL_RE.find_iter(line) {
                if let Some(obs) = make_url_obs(
                    scan_id,
                    "sherlock_bridge",
                    "sherlock",
                    entity_id,
                    m.as_str(),
                    Verdict::Candidate,
                    "Normalized from sherlock CSV/text output.",
                ) {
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
