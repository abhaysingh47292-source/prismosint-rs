use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;

use tokio::sync::broadcast;

use crate::classifier::classify_observation;
use crate::correlation::CorrelationEngine;
use crate::error::Result;
use crate::http::SafeHttpClient;
use crate::models::{
    Edge, EdgeRelation, Entity, EntityType, ModuleContract, Observation, ScanConfig, ScanContext,
    ScanEvent, ScanStatus, ScanSummary, Verdict,
};
use crate::opsec::is_loud_module;
use crate::storage::ScanStore;

fn is_pivotable(t: EntityType) -> bool {
    matches!(
        t,
        EntityType::Username
            | EntityType::Email
            | EntityType::Phone
            | EntityType::Domain
            | EntityType::FullName
            | EntityType::PersonAlias
            | EntityType::Url
            | EntityType::Document
    )
}

pub fn matches_tag_filter(
    expr: Option<&str>,
    category: &str,
    tags: &[&str],
    country: &str,
) -> bool {
    let Some(raw) = expr.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let tokens = tokenize_filter(raw);
    if tokens.is_empty() {
        return true;
    }
    let norm_cat = category.to_ascii_lowercase();
    let norm_tags: BTreeSet<String> = tags.iter().map(|t| t.to_ascii_lowercase()).collect();
    let norm_country = country.to_ascii_lowercase();
    let mut pos = 0usize;

    fn eval_or(
        tokens: &[String],
        pos: &mut usize,
        cat: &str,
        tags: &BTreeSet<String>,
        country: &str,
    ) -> bool {
        let mut res = eval_and(tokens, pos, cat, tags, country);
        while tokens.get(*pos).map(|s| s.eq_ignore_ascii_case("or")) == Some(true) {
            *pos += 1;
            let rhs = eval_and(tokens, pos, cat, tags, country);
            res = res || rhs;
        }
        res
    }

    fn eval_and(
        tokens: &[String],
        pos: &mut usize,
        cat: &str,
        tags: &BTreeSet<String>,
        country: &str,
    ) -> bool {
        let mut res = eval_not(tokens, pos, cat, tags, country);
        while tokens.get(*pos).map(|s| s.eq_ignore_ascii_case("and")) == Some(true) {
            *pos += 1;
            let rhs = eval_not(tokens, pos, cat, tags, country);
            res = res && rhs;
        }
        res
    }

    fn eval_not(
        tokens: &[String],
        pos: &mut usize,
        cat: &str,
        tags: &BTreeSet<String>,
        country: &str,
    ) -> bool {
        if tokens.get(*pos).map(|s| s.eq_ignore_ascii_case("not")) == Some(true) {
            *pos += 1;
            return !eval_not(tokens, pos, cat, tags, country);
        }
        eval_atom(tokens, pos, cat, tags, country)
    }

    fn eval_atom(
        tokens: &[String],
        pos: &mut usize,
        cat: &str,
        tags: &BTreeSet<String>,
        country: &str,
    ) -> bool {
        let Some(tok) = tokens.get(*pos) else {
            return true;
        };
        if tok == "(" {
            *pos += 1;
            let res = eval_or(tokens, pos, cat, tags, country);
            if tokens.get(*pos).map(String::as_str) == Some(")") {
                *pos += 1;
            }
            return res;
        }
        *pos += 1;
        let Some((k, v)) = tok.split_once('=') else {
            return true;
        };
        let kl = k.to_ascii_lowercase();
        let vl = v.to_ascii_lowercase();
        match kl.as_str() {
            "cat" | "category" => cat == vl || tags.contains(&vl),
            "tag" => tags.contains(&vl),
            "country" => country == vl,
            _ => false,
        }
    }

    eval_or(&tokens, &mut pos, &norm_cat, &norm_tags, &norm_country)
}

fn tokenize_filter(raw: &str) -> Vec<String> {
    let spaced = raw.replace('(', " ( ").replace(')', " ) ");
    spaced.split_whitespace().map(str::to_string).collect()
}

pub struct ScanOrchestrator {
    modules: Vec<Arc<dyn ModuleContract>>,
    store: ScanStore,
    http_client: Option<SafeHttpClient>,
    correlation: CorrelationEngine,
    event_tx: broadcast::Sender<ScanEvent>,
}

impl ScanOrchestrator {
    pub fn new(
        modules: Vec<Arc<dyn ModuleContract>>,
        store: ScanStore,
        http_client: Option<SafeHttpClient>,
    ) -> Result<Self> {
        let (event_tx, _) = broadcast::channel(256);
        Ok(Self {
            modules,
            store,
            http_client,
            correlation: CorrelationEngine::default_engine()?,
            event_tx,
        })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ScanEvent> {
        self.event_tx.subscribe()
    }

    fn is_excluded(entity: &Entity, excludes: &BTreeSet<String>) -> bool {
        if excludes.is_empty() {
            return false;
        }
        let val = entity.normalized_value.to_ascii_lowercase();
        excludes.iter().any(|ex| {
            let clean = ex.trim().to_ascii_lowercase();
            !clean.is_empty() && (val == clean || val.contains(&clean) || entity.id == clean)
        })
    }

    pub async fn run(&self, config: ScanConfig, resume: bool) -> Result<ScanSummary> {
        self.store.create_scan(&config)?;
        let rejected_ids = self.store.rejected_entity_ids()?;

        let mut visited: BTreeSet<(EntityType, String)> = if resume {
            self.store.get_processed_keys(&config.scan_id)?
        } else {
            BTreeSet::new()
        };
        let mut queued_keys = visited.clone();
        let mut queue = VecDeque::new();

        for seed in &config.seeds {
            if rejected_ids.contains(&seed.id) || Self::is_excluded(seed, &config.excludes) {
                continue;
            }
            if queued_keys.insert(seed.canonical_key()) {
                self.store.upsert_entity(&config.scan_id, seed)?;
                queue.push_back(seed.clone());
            }
        }

        let ctx = ScanContext::new(
            config.clone(),
            self.http_client.clone(),
            Some(self.event_tx.clone()),
        );
        ctx.emit(
            "scan_started",
            serde_json::json!({
                "scan_id": config.scan_id,
                "seed_count": config.seeds.len(),
                "allow_loud": config.allow_loud,
                "dry_run": config.dry_run,
            }),
        );

        let mut skipped_loud: BTreeSet<String> = BTreeSet::new();
        let mut seen_avatar_hashes: BTreeSet<(String, String)> = BTreeSet::new();
        let bridges_active = self.modules.iter().any(|m| {
            m.name().ends_with("_bridge")
                && config
                    .enabled_modules
                    .as_ref()
                    .map(|list| list.iter().any(|n| n == m.name()))
                    .unwrap_or(true)
        });
        let mut noticed_synthetic_skip = false;
        let mut pivot_count = 0usize;
        let mut task_count = 0usize;

        while let Some(entity) = queue.pop_front() {
            if task_count >= config.max_total_tasks {
                break;
            }
            if !visited.insert(entity.canonical_key()) {
                continue;
            }
            if rejected_ids.contains(&entity.id) || Self::is_excluded(&entity, &config.excludes) {
                let obs = Observation::new(
                    &config.scan_id,
                    "orchestrator",
                    &entity.id,
                    entity.entity_type,
                    &entity.value,
                    Verdict::Skipped,
                    0.0,
                    "Suppressed by persisted rejected triage state or --exclude rule.",
                );
                self.store.add_observation(&obs)?;
                self.store.mark_processed(&config.scan_id, &entity)?;
                continue;
            }

            let matching_mods: Vec<_> = self
                .modules
                .iter()
                .filter(|m| m.input_types().contains(&entity.entity_type))
                .filter(|m| {
                    config
                        .enabled_modules
                        .as_ref()
                        .map(|list| list.iter().any(|n| n == m.name()))
                        .unwrap_or(true)
                })
                .filter(|m| !config.disabled_modules.iter().any(|n| n == m.name()))
                .filter(|m| {
                    let first_cat = m.categories().first().copied().unwrap_or("");
                    matches_tag_filter(
                        config.category_filter.as_deref(),
                        first_cat,
                        m.categories(),
                        "",
                    )
                })
                .cloned()
                .collect();

            for module in matching_mods {
                if task_count >= config.max_total_tasks {
                    break;
                }
                if module.name() == "username_checker" && bridges_active && !config.has_custom_rules
                {
                    if !noticed_synthetic_skip {
                        noticed_synthetic_skip = true;
                        let obs = Observation::new(
                            &config.scan_id,
                            module.name(),
                            &entity.id,
                            entity.entity_type,
                            "synthetic .example rules",
                            Verdict::Skipped,
                            0.0,
                            "Auto-skipped 42 synthetic .example fixture rules because live CLI bridges are active without custom --rules.",
                        );
                        self.store.add_observation(&obs)?;
                        ctx.emit("observation", serde_json::to_value(&obs)?);
                    }
                    continue;
                }

                if is_loud_module(module.name(), module.is_loud()) && !config.allow_loud {
                    skipped_loud.insert(module.name().to_string());
                    let obs = Observation::new(
                        &config.scan_id,
                        module.name(),
                        &entity.id,
                        entity.entity_type,
                        &entity.value,
                        Verdict::Skipped,
                        0.0,
                        format!(
                            "Skipped by LOUD_MODULES OPSEC gate: '{}' may send an alert. Pass --allow-loud to override.",
                            module.name()
                        ),
                    );
                    self.store.add_observation(&obs)?;
                    ctx.emit("observation", serde_json::to_value(&obs)?);
                    continue;
                }
                if config.dry_run {
                    let obs = Observation::new(
                        &config.scan_id,
                        module.name(),
                        &entity.id,
                        entity.entity_type,
                        &entity.value,
                        Verdict::Skipped,
                        0.0,
                        "Dry-run mode enabled; module execution skipped.",
                    );
                    self.store.add_observation(&obs)?;
                    ctx.emit("observation", serde_json::to_value(&obs)?);
                    continue;
                }

                task_count += 1;
                let raw_list = module.run(&entity, &ctx).await;
                for raw_obs in raw_list {
                    let classified = classify_observation(raw_obs, Some(&entity.value));
                    if classified.entity_type == EntityType::AvatarHash {
                        let dedup_key = (
                            classified.input_entity_id.clone(),
                            classified.value.to_ascii_lowercase(),
                        );
                        if !seen_avatar_hashes.insert(dedup_key) {
                            continue;
                        }
                    }
                    self.store.add_observation(&classified)?;
                    ctx.emit("observation", serde_json::to_value(&classified)?);

                    if matches!(classified.verdict, Verdict::Confirmed | Verdict::Candidate) {
                        let mut derived = Entity::new(
                            classified.entity_type,
                            classified.value.clone(),
                            entity.depth + 1,
                        );
                        derived.source_observation_id = Some(classified.id.clone());
                        if Self::is_excluded(&derived, &config.excludes)
                            || rejected_ids.contains(&derived.id)
                        {
                            continue;
                        }
                        self.store.upsert_entity(&config.scan_id, &derived)?;
                        if derived.id != entity.id {
                            let relation = if classified.entity_type == EntityType::Url {
                                EdgeRelation::RegisteredOn
                            } else if classified.entity_type == EntityType::AvatarHash {
                                EdgeRelation::SharesAvatar
                            } else {
                                EdgeRelation::PivotsTo
                            };
                            if let Ok(edge) = Edge::new(
                                &entity.id,
                                &derived.id,
                                relation,
                                classified.confidence_score,
                                classified.verdict == Verdict::Confirmed,
                            ) {
                                self.store.add_edge(&config.scan_id, &edge)?;
                                ctx.emit("edge", serde_json::to_value(&edge)?);
                            }
                        }

                        let can_pivot = is_pivotable(derived.entity_type)
                            && entity.depth < config.max_depth
                            && pivot_count < config.max_pivots
                            && !queued_keys.contains(&derived.canonical_key())
                            && (classified.verdict == Verdict::Confirmed
                                || config.allow_candidate_pivots);
                        if can_pivot {
                            queued_keys.insert(derived.canonical_key());
                            queue.push_back(derived);
                            pivot_count += 1;
                        }
                    }
                }
            }
            self.store.mark_processed(&config.scan_id, &entity)?;
        }

        // Run YAML correlation engine across accumulated scan graph.
        let entities = self.store.get_entities(&config.scan_id)?;
        let observations = self.store.get_observations(&config.scan_id)?;
        let edges = self.store.get_edges(&config.scan_id)?;
        let (findings, corr_edges) =
            self.correlation
                .evaluate(&config.scan_id, &entities, &observations, &edges);
        for edge in &corr_edges {
            self.store.add_edge(&config.scan_id, edge)?;
        }
        for finding in &findings {
            self.store.add_correlation(finding)?;
            ctx.emit("correlation", serde_json::to_value(finding)?);
        }

        let skipped_vec: Vec<String> = skipped_loud.into_iter().collect();
        self.store.update_scan_status(
            &config.scan_id,
            ScanStatus::Completed,
            Some(&skipped_vec),
        )?;
        let summary = self
            .store
            .get_scan_summary(&config.scan_id)?
            .expect("scan summary must exist after run");
        ctx.emit("scan_completed", serde_json::to_value(&summary)?);
        Ok(summary)
    }
}
