use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};

use crate::error::Result;
use crate::models::{
    CorrelationFinding, Edge, EdgeRelation, Entity, EntityType, Observation, ScanConfig,
    ScanStatus, ScanSummary, Severity, TriageState, Verdict,
};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    config_json TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    skipped_loud_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS entities (
    scan_id TEXT NOT NULL,
    id TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    value TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    depth INTEGER NOT NULL DEFAULT 0,
    source_observation_id TEXT,
    attributes_json TEXT NOT NULL DEFAULT '{}',
    triage_state TEXT NOT NULL DEFAULT 'unreviewed',
    PRIMARY KEY (scan_id, id),
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_entities_scan_key
    ON entities(scan_id, entity_type, normalized_value);

CREATE TABLE IF NOT EXISTS observations (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    module TEXT NOT NULL,
    source_tool TEXT NOT NULL,
    input_entity_id TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    value TEXT NOT NULL,
    url TEXT,
    verdict TEXT NOT NULL,
    confidence_score REAL NOT NULL,
    evidence_json TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    diagnostic_reason TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_observations_scan_verdict
    ON observations(scan_id, verdict);

CREATE TABLE IF NOT EXISTS edges (
    scan_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    weight REAL NOT NULL,
    verified INTEGER NOT NULL,
    PRIMARY KEY (scan_id, source_id, target_id, relation),
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS correlations (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence_score REAL NOT NULL,
    description TEXT NOT NULL,
    matched_observation_ids_json TEXT NOT NULL,
    matched_entity_ids_json TEXT NOT NULL,
    suggested_pivot TEXT,
    timestamp TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS global_triage (
    entity_id TEXT PRIMARY KEY,
    triage_state TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_checkpoint (
    scan_id TEXT NOT NULL,
    canonical_key TEXT NOT NULL,
    PRIMARY KEY (scan_id, canonical_key),
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);
"#;

#[derive(Clone)]
pub struct ScanStore {
    conn: Arc<Mutex<Connection>>,
    is_memory: bool,
}

impl ScanStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(p)?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            is_memory: false,
        };
        store.configure()?;
        store.migrate()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            is_memory: true,
        };
        store.configure()?;
        store.migrate()?;
        Ok(store)
    }

    fn configure(&self) -> Result<()> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        if !self.is_memory {
            conn.pragma_update(None, "journal_mode", "WAL")?;
            conn.pragma_update(None, "synchronous", "NORMAL")?;
        }
        Ok(())
    }

    fn migrate(&self) -> Result<()> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)",
            [],
        )?;
        let applied: Option<i64> = conn
            .query_row(
                "SELECT version FROM schema_migrations WHERE version = 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if applied.is_none() {
            conn.execute_batch(SCHEMA_SQL)?;
            conn.execute(
                "INSERT INTO schema_migrations(version, applied_at) VALUES (1, ?1)",
                params![Utc::now().to_rfc3339()],
            )?;
        }
        Ok(())
    }

    pub fn journal_mode(&self) -> Result<String> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mode: String = conn.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
        Ok(mode.to_ascii_lowercase())
    }

    pub fn busy_timeout(&self) -> Result<i64> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let ms: i64 = conn.pragma_query_value(None, "busy_timeout", |r| r.get(0))?;
        Ok(ms)
    }

    pub fn schema_version(&self) -> Result<i64> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let ver: Option<i64> = conn
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
                r.get(0)
            })
            .optional()?
            .flatten();
        Ok(ver.unwrap_or(0))
    }

    pub fn create_scan(&self, config: &ScanConfig) -> Result<()> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT OR IGNORE INTO scans(scan_id, status, config_json, started_at) VALUES (?1, ?2, ?3, ?4)",
            params![
                config.scan_id,
                ScanStatus::Running.as_str(),
                serde_json::to_string(config)?,
                Utc::now().to_rfc3339(),
            ],
        )?;
        drop(conn);
        for seed in &config.seeds {
            self.upsert_entity(&config.scan_id, seed)?;
        }
        Ok(())
    }

    pub fn update_scan_status(
        &self,
        scan_id: &str,
        status: ScanStatus,
        skipped_loud: Option<&[String]>,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let finished = matches!(
            status,
            ScanStatus::Completed | ScanStatus::Failed | ScanStatus::Cancelled
        )
        .then(|| Utc::now().to_rfc3339());
        if let Some(loud) = skipped_loud {
            let mut sorted = loud.to_vec();
            sorted.sort();
            sorted.dedup();
            conn.execute(
                "UPDATE scans SET status = ?1, finished_at = ?2, skipped_loud_json = ?3 WHERE scan_id = ?4",
                params![status.as_str(), finished, serde_json::to_string(&sorted)?, scan_id],
            )?;
        } else {
            conn.execute(
                "UPDATE scans SET status = ?1, finished_at = ?2 WHERE scan_id = ?3",
                params![status.as_str(), finished, scan_id],
            )?;
        }
        Ok(())
    }

    pub fn upsert_entity(&self, scan_id: &str, entity: &Entity) -> Result<()> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let persisted_triage: Option<String> = conn
            .query_row(
                "SELECT triage_state FROM global_triage WHERE entity_id = ?1",
                params![entity.id],
                |r| r.get(0),
            )
            .optional()?;
        let triage = persisted_triage.unwrap_or_else(|| entity.triage_state.as_str().to_string());
        conn.execute(
            r#"
            INSERT INTO entities(
                scan_id, id, entity_type, value, normalized_value,
                depth, source_observation_id, attributes_json, triage_state
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            ON CONFLICT(scan_id, id) DO UPDATE SET
                depth = MIN(entities.depth, excluded.depth),
                attributes_json = excluded.attributes_json
            "#,
            params![
                scan_id,
                entity.id,
                entity.entity_type.as_str(),
                entity.value,
                entity.normalized_value,
                entity.depth,
                entity.source_observation_id,
                serde_json::to_string(&entity.attributes)?,
                triage,
            ],
        )?;
        Ok(())
    }

    pub fn set_triage_state(&self, entity_id: &str, state: TriageState) -> Result<usize> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO global_triage(entity_id, triage_state, updated_at) VALUES (?1, ?2, ?3)",
            params![entity_id, state.as_str(), Utc::now().to_rfc3339()],
        )?;
        let updated = conn.execute(
            "UPDATE entities SET triage_state = ?1 WHERE id = ?2",
            params![state.as_str(), entity_id],
        )?;
        Ok(updated)
    }

    pub fn get_triage_state(&self, entity_id: &str) -> Result<TriageState> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let raw: Option<String> = conn
            .query_row(
                "SELECT triage_state FROM global_triage WHERE entity_id = ?1",
                params![entity_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(raw
            .and_then(|s| TriageState::from_str(&s).ok())
            .unwrap_or(TriageState::Unreviewed))
    }

    pub fn rejected_entity_ids(&self) -> Result<BTreeSet<String>> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut stmt =
            conn.prepare("SELECT entity_id FROM global_triage WHERE triage_state = 'rejected'")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut set = BTreeSet::new();
        for row in rows {
            set.insert(row?);
        }
        Ok(set)
    }

    pub fn add_observation(&self, obs: &Observation) -> Result<()> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            r#"
            INSERT OR REPLACE INTO observations(
                id, scan_id, module, source_tool, input_entity_id,
                entity_type, value, url, verdict, confidence_score,
                evidence_json, timestamp, diagnostic_reason
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            "#,
            params![
                obs.id,
                obs.scan_id,
                obs.module,
                obs.source_tool,
                obs.input_entity_id,
                obs.entity_type.as_str(),
                obs.value,
                obs.url,
                obs.verdict.as_str(),
                obs.confidence_score,
                serde_json::to_string(&obs.evidence)?,
                obs.timestamp.to_rfc3339(),
                obs.diagnostic_reason,
            ],
        )?;
        Ok(())
    }

    pub fn add_edge(&self, scan_id: &str, edge: &Edge) -> Result<()> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            r#"
            INSERT INTO edges(scan_id, source_id, target_id, relation, weight, verified)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(scan_id, source_id, target_id, relation) DO UPDATE SET
                weight = MAX(edges.weight, excluded.weight),
                verified = MAX(edges.verified, excluded.verified)
            "#,
            params![
                scan_id,
                edge.source_id,
                edge.target_id,
                edge.relation.as_str(),
                edge.weight,
                if edge.verified { 1 } else { 0 },
            ],
        )?;
        Ok(())
    }

    pub fn add_correlation(&self, finding: &CorrelationFinding) -> Result<()> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            r#"
            INSERT OR REPLACE INTO correlations(
                id, scan_id, rule_id, title, severity, confidence_score,
                description, matched_observation_ids_json,
                matched_entity_ids_json, suggested_pivot, timestamp
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            "#,
            params![
                finding.id,
                finding.scan_id,
                finding.rule_id,
                finding.title,
                finding.severity.as_str(),
                finding.confidence_score,
                finding.description,
                serde_json::to_string(&finding.matched_observation_ids)?,
                serde_json::to_string(&finding.matched_entity_ids)?,
                finding.suggested_pivot,
                finding.timestamp.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn mark_processed(&self, scan_id: &str, entity: &Entity) -> Result<()> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let key = format!(
            "{}:{}",
            entity.entity_type.as_str(),
            entity.normalized_value
        );
        conn.execute(
            "INSERT OR IGNORE INTO scan_checkpoint(scan_id, canonical_key) VALUES (?1, ?2)",
            params![scan_id, key],
        )?;
        Ok(())
    }

    pub fn get_processed_keys(&self, scan_id: &str) -> Result<BTreeSet<(EntityType, String)>> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut stmt =
            conn.prepare("SELECT canonical_key FROM scan_checkpoint WHERE scan_id = ?1")?;
        let rows = stmt.query_map(params![scan_id], |r| r.get::<_, String>(0))?;
        let mut out = BTreeSet::new();
        for row in rows {
            let s = row?;
            if let Some((t, v)) = s.split_once(':') {
                if let Ok(et) = EntityType::from_str(t) {
                    out.insert((et, v.to_string()));
                }
            }
        }
        Ok(out)
    }

    pub fn list_scans(&self, limit: usize) -> Result<Vec<ScanSummary>> {
        let ids: Vec<String> = {
            let conn = self.conn.lock().expect("store lock poisoned");
            let mut stmt =
                conn.prepare("SELECT scan_id FROM scans ORDER BY started_at DESC LIMIT ?1")?;
            let rows = stmt.query_map(params![limit as i64], |r| r.get::<_, String>(0))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        let mut out = Vec::new();
        for id in ids {
            if let Some(s) = self.get_scan_summary(&id)? {
                out.push(s);
            }
        }
        Ok(out)
    }

    pub fn get_scan_summary(&self, scan_id: &str) -> Result<Option<ScanSummary>> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let scan_row: Option<(String, String, Option<String>, String)> = conn
            .query_row(
                "SELECT status, started_at, finished_at, skipped_loud_json FROM scans WHERE scan_id = ?1",
                params![scan_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((status_s, started_s, finished_s, skipped_s)) = scan_row else {
            return Ok(None);
        };

        let mut counts = BTreeMap::new();
        let mut stmt = conn.prepare(
            "SELECT verdict, COUNT(*) FROM observations WHERE scan_id = ?1 GROUP BY verdict",
        )?;
        let rows = stmt.query_map(params![scan_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (v, c) = row?;
            counts.insert(v, c as usize);
        }

        let obs_count: usize = counts.values().sum();
        let entity_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM entities WHERE scan_id = ?1",
            params![scan_id],
            |r| r.get(0),
        )?;
        let edge_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM edges WHERE scan_id = ?1",
            params![scan_id],
            |r| r.get(0),
        )?;
        let corr_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM correlations WHERE scan_id = ?1",
            params![scan_id],
            |r| r.get(0),
        )?;

        let status = match status_s.as_str() {
            "pending" => ScanStatus::Pending,
            "running" => ScanStatus::Running,
            "failed" => ScanStatus::Failed,
            "cancelled" => ScanStatus::Cancelled,
            _ => ScanStatus::Completed,
        };
        let started_at = DateTime::parse_from_rfc3339(&started_s)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
        let finished_at = finished_s
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc));
        let skipped_loud_modules: Vec<String> =
            serde_json::from_str(&skipped_s).unwrap_or_default();

        Ok(Some(ScanSummary {
            scan_id: scan_id.to_string(),
            status,
            started_at,
            finished_at,
            counts_by_verdict: counts,
            entity_count: entity_count as usize,
            observation_count: obs_count,
            edge_count: edge_count as usize,
            correlation_count: corr_count as usize,
            skipped_loud_modules,
        }))
    }

    pub fn get_entities(&self, scan_id: &str) -> Result<Vec<Entity>> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, entity_type, value, normalized_value, depth, source_observation_id, attributes_json, triage_state \
             FROM entities WHERE scan_id = ?1 ORDER BY depth ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![scan_id], |r| {
            let et_s: String = r.get(1)?;
            let attr_s: String = r.get(6)?;
            let tri_s: String = r.get(7)?;
            Ok(Entity {
                id: r.get(0)?,
                entity_type: EntityType::from_str(&et_s).unwrap_or(EntityType::MetadataLeak),
                value: r.get(2)?,
                normalized_value: r.get(3)?,
                depth: r.get::<_, i64>(4)? as u32,
                source_observation_id: r.get(5)?,
                attributes: serde_json::from_str(&attr_s).unwrap_or_default(),
                triage_state: TriageState::from_str(&tri_s).unwrap_or(TriageState::Unreviewed),
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn get_observations(&self, scan_id: &str) -> Result<Vec<Observation>> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, scan_id, module, source_tool, input_entity_id, entity_type, value, url, \
             verdict, confidence_score, evidence_json, timestamp, diagnostic_reason \
             FROM observations WHERE scan_id = ?1 ORDER BY timestamp ASC",
        )?;
        let rows = stmt.query_map(params![scan_id], |r| {
            let et_s: String = r.get(5)?;
            let v_s: String = r.get(8)?;
            let ev_s: String = r.get(10)?;
            let ts_s: String = r.get(11)?;
            Ok(Observation {
                id: r.get(0)?,
                scan_id: r.get(1)?,
                module: r.get(2)?,
                source_tool: r.get(3)?,
                input_entity_id: r.get(4)?,
                entity_type: EntityType::from_str(&et_s).unwrap_or(EntityType::MetadataLeak),
                value: r.get(6)?,
                url: r.get(7)?,
                verdict: Verdict::from_str(&v_s).unwrap_or(Verdict::Error),
                confidence_score: r.get(9)?,
                evidence: serde_json::from_str(&ev_s).unwrap_or_default(),
                timestamp: DateTime::parse_from_rfc3339(&ts_s)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
                diagnostic_reason: r.get(12)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn get_edges(&self, scan_id: &str) -> Result<Vec<Edge>> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT source_id, target_id, relation, weight, verified \
             FROM edges WHERE scan_id = ?1 ORDER BY source_id ASC, target_id ASC",
        )?;
        let rows = stmt.query_map(params![scan_id], |r| {
            let rel_s: String = r.get(2)?;
            let ver_i: i64 = r.get(4)?;
            Ok(Edge {
                source_id: r.get(0)?,
                target_id: r.get(1)?,
                relation: EdgeRelation::from_str(&rel_s).unwrap_or(EdgeRelation::PivotsTo),
                weight: r.get(3)?,
                verified: ver_i != 0,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn get_correlations(&self, scan_id: &str) -> Result<Vec<CorrelationFinding>> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, scan_id, rule_id, title, severity, confidence_score, description, \
             matched_observation_ids_json, matched_entity_ids_json, suggested_pivot, timestamp \
             FROM correlations WHERE scan_id = ?1 ORDER BY confidence_score DESC",
        )?;
        let rows = stmt.query_map(params![scan_id], |r| {
            let sev_s: String = r.get(4)?;
            let obs_s: String = r.get(7)?;
            let ent_s: String = r.get(8)?;
            let ts_s: String = r.get(10)?;
            Ok(CorrelationFinding {
                id: r.get(0)?,
                scan_id: r.get(1)?,
                rule_id: r.get(2)?,
                title: r.get(3)?,
                severity: Severity::from_str(&sev_s).unwrap_or(Severity::Low),
                confidence_score: r.get(5)?,
                description: r.get(6)?,
                matched_observation_ids: serde_json::from_str(&obs_s).unwrap_or_default(),
                matched_entity_ids: serde_json::from_str(&ent_s).unwrap_or_default(),
                suggested_pivot: r.get(9)?,
                timestamp: DateTime::parse_from_rfc3339(&ts_s)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }
}
