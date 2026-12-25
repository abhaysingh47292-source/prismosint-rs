use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::error::{PrismError, Result};
use crate::models::{
    CorrelationFinding, Edge, EdgeRelation, Entity, EntityType, Observation, Severity, Verdict,
};

pub const EMBEDDED_CORRELATIONS_YAML: &str = include_str!("../../../rules/correlations.yaml");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelationRule {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: f64,
    pub evaluator: String,
    pub description: String,
    pub suggested_pivot: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CorrelationRuleset {
    #[allow(dead_code)]
    version: u32,
    rules: Vec<CorrelationRule>,
}

const KNOWN_EVALUATORS: &[&str] = &[
    "shared_avatar_hash",
    "email_local_handle_bio_overlap",
    "conflicting_verdicts",
    "doc_author_email_match",
    "rel_me_link_match",
    "phone_geo_conflict",
    "breach_flag_email",
    "multi_platform_confirmed",
    "shared_external_link",
    "gps_metadata_leak",
    "shared_creator_tool",
    "recovery_hint_present",
    "domain_ct_subdomains",
    "multi_tool_corroboration",
];

pub fn load_default_rules() -> Result<Vec<CorrelationRule>> {
    parse_rules_yaml(EMBEDDED_CORRELATIONS_YAML)
}

pub fn load_rules_from_file(path: impl AsRef<Path>) -> Result<Vec<CorrelationRule>> {
    let text = std::fs::read_to_string(path)?;
    parse_rules_yaml(&text)
}

pub fn parse_rules_yaml(yaml_text: &str) -> Result<Vec<CorrelationRule>> {
    let ruleset: CorrelationRuleset = serde_yaml::from_str(yaml_text)?;
    if ruleset.rules.is_empty() {
        return Err(PrismError::RuleValidation(
            "ruleset contains no rules".to_string(),
        ));
    }
    for rule in &ruleset.rules {
        if !KNOWN_EVALUATORS.contains(&rule.evaluator.as_str()) {
            return Err(PrismError::RuleValidation(format!(
                "rule '{}' references unknown evaluator '{}'",
                rule.id, rule.evaluator
            )));
        }
    }
    Ok(ruleset.rules)
}

pub struct CorrelationEngine {
    pub rules: Vec<CorrelationRule>,
}

impl CorrelationEngine {
    pub fn default_engine() -> Result<Self> {
        Ok(Self {
            rules: load_default_rules()?,
        })
    }

    pub fn evaluate(
        &self,
        scan_id: &str,
        entities: &[Entity],
        observations: &[Observation],
        _edges: &[Edge],
    ) -> (Vec<CorrelationFinding>, Vec<Edge>) {
        let mut findings = Vec::new();
        let mut new_edges = Vec::new();

        for rule in &self.rules {
            let hits = eval_rule(rule, entities, observations);
            for (obs_ids, entity_ids, detail) in hits {
                let short = Uuid::new_v4().simple().to_string();
                let description = if detail.is_empty() {
                    rule.description.clone()
                } else {
                    format!("{} ({detail})", rule.description)
                };
                findings.push(CorrelationFinding {
                    id: format!("cor_{}", &short[..16]),
                    scan_id: scan_id.to_string(),
                    rule_id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity,
                    confidence_score: rule.confidence,
                    description,
                    matched_observation_ids: obs_ids,
                    matched_entity_ids: entity_ids.clone(),
                    suggested_pivot: rule.suggested_pivot.clone(),
                    timestamp: Utc::now(),
                });
                if rule.evaluator == "shared_avatar_hash" && entity_ids.len() >= 2 {
                    for pair in entity_ids.windows(2) {
                        if let Ok(edge) = Edge::new(
                            &pair[0],
                            &pair[1],
                            EdgeRelation::SharesAvatar,
                            rule.confidence,
                            true,
                        ) {
                            new_edges.push(edge);
                        }
                    }
                }
            }
        }
        (findings, new_edges)
    }
}

fn tokenize(text: Option<&str>) -> BTreeSet<String> {
    let Some(t) = text else {
        return BTreeSet::new();
    };
    const STOP: &[&str] = &[
        "the", "and", "for", "with", "that", "this", "from", "are", "was",
    ];
    t.split(|c: char| !c.is_alphanumeric())
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| s.len() >= 4 && !STOP.contains(&s.as_str()))
        .collect()
}

type Hit = (Vec<String>, Vec<String>, String);

fn is_hit(v: Verdict) -> bool {
    matches!(v, Verdict::Confirmed | Verdict::Candidate)
}

fn eval_rule(
    rule: &CorrelationRule,
    entities: &[Entity],
    observations: &[Observation],
) -> Vec<Hit> {
    match rule.evaluator.as_str() {
        "shared_avatar_hash" => {
            let mut owners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            let mut obs_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for o in observations {
                if o.entity_type == EntityType::AvatarHash && is_hit(o.verdict) {
                    let key = o.value.to_ascii_lowercase();
                    owners
                        .entry(key.clone())
                        .or_default()
                        .insert(o.input_entity_id.clone());
                    obs_map.entry(key).or_default().push(o.id.clone());
                }
            }
            owners
                .into_iter()
                .filter(|(_, set)| set.len() >= 2)
                .map(|(h, set)| {
                    (
                        obs_map.remove(&h).unwrap_or_default(),
                        set.into_iter().collect(),
                        format!("Shared perceptual hash: {h}"),
                    )
                })
                .collect()
        }
        "email_local_handle_bio_overlap" => {
            let mut hits = Vec::new();
            let emails: Vec<_> = entities
                .iter()
                .filter(|e| e.entity_type == EntityType::Email)
                .collect();
            let users: Vec<_> = entities
                .iter()
                .filter(|e| e.entity_type == EntityType::Username)
                .collect();
            for em in emails {
                let local = em.normalized_value.split('@').next().unwrap_or("");
                let em_obs: Vec<_> = observations
                    .iter()
                    .filter(|o| {
                        o.input_entity_id == em.id
                            || o.value.eq_ignore_ascii_case(&em.normalized_value)
                    })
                    .collect();
                let mut em_tok = BTreeSet::new();
                for o in &em_obs {
                    em_tok.extend(tokenize(o.evidence.bio.as_deref()));
                    em_tok.extend(tokenize(o.evidence.title.as_deref()));
                }
                for u in &users {
                    if u.normalized_value != local {
                        continue;
                    }
                    let u_obs: Vec<_> = observations
                        .iter()
                        .filter(|o| o.input_entity_id == u.id && is_hit(o.verdict))
                        .collect();
                    if u_obs.is_empty() {
                        continue;
                    }
                    let mut u_tok = BTreeSet::new();
                    for o in &u_obs {
                        u_tok.extend(tokenize(o.evidence.bio.as_deref()));
                        u_tok.extend(tokenize(o.evidence.title.as_deref()));
                    }
                    let overlap: Vec<_> = em_tok.intersection(&u_tok).cloned().collect();
                    let detail = if overlap.is_empty() {
                        format!("Exact local-part match '{local}'")
                    } else {
                        format!("Overlap keywords: {}", overlap.join(", "))
                    };
                    let mut oids: Vec<_> = em_obs.iter().map(|o| o.id.clone()).collect();
                    oids.extend(u_obs.iter().map(|o| o.id.clone()));
                    hits.push((oids, vec![em.id.clone(), u.id.clone()], detail));
                }
            }
            hits
        }
        "conflicting_verdicts" => {
            let conf: Vec<_> = observations
                .iter()
                .filter(|o| o.verdict == Verdict::Conflicting)
                .collect();
            if conf.is_empty() {
                Vec::new()
            } else {
                let ents: BTreeSet<_> = conf.iter().map(|o| o.input_entity_id.clone()).collect();
                vec![(
                    conf.iter().map(|o| o.id.clone()).collect(),
                    ents.into_iter().collect(),
                    format!("{} conflicting observation(s) flagged", conf.len()),
                )]
            }
        }
        "doc_author_email_match" => {
            let mut doc_em: BTreeMap<String, Vec<&Observation>> = BTreeMap::new();
            let mut oth_em: BTreeMap<String, Vec<&Observation>> = BTreeMap::new();
            for o in observations {
                if o.entity_type != EntityType::Email {
                    continue;
                }
                let k = o.value.trim().to_ascii_lowercase();
                if o.module == "doc_metadata" {
                    doc_em.entry(k).or_default().push(o);
                } else if is_hit(o.verdict) {
                    oth_em.entry(k).or_default().push(o);
                }
            }
            let mut hits = Vec::new();
            for (email, d_list) in doc_em {
                if let Some(o_list) = oth_em.get(&email) {
                    let mut oids = Vec::new();
                    let mut eids = BTreeSet::new();
                    for o in d_list.iter().chain(o_list.iter()) {
                        oids.push(o.id.clone());
                        eids.insert(o.input_entity_id.clone());
                    }
                    hits.push((
                        oids,
                        eids.into_iter().collect(),
                        format!("Document email '{email}' matched"),
                    ));
                }
            }
            hits
        }
        "rel_me_link_match" => {
            let confirmed: BTreeMap<String, &Observation> = observations
                .iter()
                .filter(|o| is_hit(o.verdict))
                .filter_map(|o| {
                    o.url
                        .as_ref()
                        .map(|u| (u.trim_end_matches('/').to_ascii_lowercase(), o))
                })
                .collect();
            let mut hits = Vec::new();
            for o in observations {
                if let Some(arr) = o
                    .evidence
                    .metadata
                    .get("rel_me_links")
                    .and_then(|v| v.as_array())
                {
                    for val in arr {
                        if let Some(link) = val.as_str() {
                            let norm = link.trim_end_matches('/').to_ascii_lowercase();
                            if let Some(target) = confirmed.get(&norm) {
                                if target.id != o.id {
                                    let mut eids = BTreeSet::new();
                                    eids.insert(o.input_entity_id.clone());
                                    eids.insert(target.input_entity_id.clone());
                                    hits.push((
                                        vec![o.id.clone(), target.id.clone()],
                                        eids.into_iter().collect(),
                                        format!("rel='me' verified: {link}"),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            hits
        }
        "phone_geo_conflict" => {
            let mut regions: BTreeMap<String, &Observation> = BTreeMap::new();
            let mut geos = Vec::new();
            for o in observations {
                if o.entity_type == EntityType::Phone {
                    if let Some(r) = o
                        .evidence
                        .metadata
                        .get("region_code")
                        .and_then(|v| v.as_str())
                    {
                        regions.insert(r.to_ascii_uppercase(), o);
                    }
                }
                if o.entity_type == EntityType::GeoPlace {
                    geos.push(o);
                }
            }
            let mut hits = Vec::new();
            for (reg, p_obs) in regions {
                for g_obs in &geos {
                    if let Some(cc) = g_obs
                        .evidence
                        .metadata
                        .get("country_code")
                        .and_then(|v| v.as_str())
                    {
                        let ccu = cc.to_ascii_uppercase();
                        if !ccu.is_empty() && ccu != reg {
                            let mut eids = BTreeSet::new();
                            eids.insert(p_obs.input_entity_id.clone());
                            eids.insert(g_obs.input_entity_id.clone());
                            hits.push((
                                vec![p_obs.id.clone(), g_obs.id.clone()],
                                eids.into_iter().collect(),
                                format!("Phone region {reg} vs geo {ccu}"),
                            ));
                        }
                    }
                }
            }
            hits
        }
        "breach_flag_email" => {
            let flags: Vec<_> = observations
                .iter()
                .filter(|o| o.entity_type == EntityType::BreachFlag && is_hit(o.verdict))
                .collect();
            if flags.is_empty() {
                Vec::new()
            } else {
                let eids: BTreeSet<_> = flags.iter().map(|o| o.input_entity_id.clone()).collect();
                vec![(
                    flags.iter().map(|o| o.id.clone()).collect(),
                    eids.into_iter().collect(),
                    format!("{} exposure indicator(s)", flags.len()),
                )]
            }
        }
        "multi_platform_confirmed" => {
            let mut by_ent: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            let mut obs_ent: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for o in observations {
                if o.verdict != Verdict::Confirmed {
                    continue;
                }
                if let Some(u) = o.url.as_deref() {
                    if let Ok(parsed) = Url::parse(u) {
                        if let Some(host) = parsed.host_str() {
                            by_ent
                                .entry(o.input_entity_id.clone())
                                .or_default()
                                .insert(host.to_ascii_lowercase());
                            obs_ent
                                .entry(o.input_entity_id.clone())
                                .or_default()
                                .push(o.id.clone());
                        }
                    }
                }
            }
            by_ent
                .into_iter()
                .filter(|(_, h)| h.len() >= 3)
                .map(|(eid, h)| {
                    let hosts: Vec<_> = h.into_iter().collect();
                    (
                        obs_ent.remove(&eid).unwrap_or_default(),
                        vec![eid],
                        format!("Confirmed on hosts: {}", hosts.join(", ")),
                    )
                })
                .collect()
        }
        "shared_external_link" => {
            let mut by_link: BTreeMap<String, Vec<&Observation>> = BTreeMap::new();
            for o in observations {
                if !is_hit(o.verdict) {
                    continue;
                }
                for link in &o.evidence.extracted_links {
                    by_link
                        .entry(link.trim_end_matches('/').to_ascii_lowercase())
                        .or_default()
                        .push(o);
                }
            }
            let mut hits = Vec::new();
            for (link, group) in by_link {
                let urls: BTreeSet<_> = group.iter().filter_map(|o| o.url.as_ref()).collect();
                let ents: BTreeSet<_> = group.iter().map(|o| o.input_entity_id.clone()).collect();
                if urls.len() >= 2 || ents.len() >= 2 {
                    hits.push((
                        group.iter().map(|o| o.id.clone()).collect(),
                        ents.into_iter().collect(),
                        format!("Shared link: {link}"),
                    ));
                }
            }
            hits
        }
        "gps_metadata_leak" => {
            let gps: Vec<_> = observations
                .iter()
                .filter(|o| {
                    o.entity_type == EntityType::GeoPlace
                        && o.evidence.metadata.get("has_gps").and_then(|v| v.as_bool())
                            == Some(true)
                })
                .collect();
            if gps.is_empty() {
                Vec::new()
            } else {
                let eids: BTreeSet<_> = gps.iter().map(|o| o.input_entity_id.clone()).collect();
                vec![(
                    gps.iter().map(|o| o.id.clone()).collect(),
                    eids.into_iter().collect(),
                    format!("{} GPS metadata tag(s)", gps.len()),
                )]
            }
        }
        "shared_creator_tool" => {
            let mut by_tool: BTreeMap<String, Vec<&Observation>> = BTreeMap::new();
            for o in observations {
                if let Some(tool) = o
                    .evidence
                    .metadata
                    .get("creator_tool")
                    .and_then(|v| v.as_str())
                {
                    let clean = tool.trim().to_ascii_lowercase();
                    if !clean.is_empty() {
                        by_tool.entry(clean).or_default().push(o);
                    }
                }
            }
            by_tool
                .into_iter()
                .filter_map(|(tool, group)| {
                    let ents: BTreeSet<_> =
                        group.iter().map(|o| o.input_entity_id.clone()).collect();
                    (ents.len() >= 2).then(|| {
                        (
                            group.iter().map(|o| o.id.clone()).collect(),
                            ents.into_iter().collect(),
                            format!("Shared creator tool: {tool}"),
                        )
                    })
                })
                .collect()
        }
        "recovery_hint_present" => {
            let hinted: Vec<_> = observations
                .iter()
                .filter(|o| o.evidence.recovery_hint.is_some() && is_hit(o.verdict))
                .collect();
            if hinted.is_empty() {
                Vec::new()
            } else {
                let eids: BTreeSet<_> = hinted.iter().map(|o| o.input_entity_id.clone()).collect();
                vec![(
                    hinted.iter().map(|o| o.id.clone()).collect(),
                    eids.into_iter().collect(),
                    format!("{} recovery hint(s) recorded", hinted.len()),
                )]
            }
        }
        "domain_ct_subdomains" => {
            let ct: Vec<_> = observations
                .iter()
                .filter(|o| {
                    o.entity_type == EntityType::Domain
                        && o.evidence.metadata.get("source").and_then(|v| v.as_str())
                            == Some("crt.sh")
                })
                .collect();
            if ct.len() < 2 {
                Vec::new()
            } else {
                let eids: BTreeSet<_> = ct.iter().map(|o| o.input_entity_id.clone()).collect();
                vec![(
                    ct.iter().map(|o| o.id.clone()).collect(),
                    eids.into_iter().collect(),
                    format!("{} CT subdomain(s)", ct.len()),
                )]
            }
        }
        "multi_tool_corroboration" => {
            let mut tools_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            let mut obs_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
            let mut ent_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for o in observations {
                if !is_hit(o.verdict) {
                    continue;
                }
                let key = o
                    .url
                    .as_deref()
                    .unwrap_or(&o.value)
                    .trim_end_matches('/')
                    .to_ascii_lowercase();
                tools_map
                    .entry(key.clone())
                    .or_default()
                    .insert(o.source_tool.to_ascii_lowercase());
                obs_map.entry(key.clone()).or_default().push(o.id.clone());
                ent_map
                    .entry(key)
                    .or_default()
                    .insert(o.input_entity_id.clone());
            }
            tools_map
                .into_iter()
                .filter(|(_, ts)| ts.len() >= 2)
                .map(|(k, ts)| {
                    let tlist: Vec<_> = ts.into_iter().collect();
                    (
                        obs_map.remove(&k).unwrap_or_default(),
                        ent_map.remove(&k).unwrap_or_default().into_iter().collect(),
                        format!("Corroborated by {} for '{k}'", tlist.join(", ")),
                    )
                })
                .collect()
        }
        _ => Vec::new(),
    }
}
