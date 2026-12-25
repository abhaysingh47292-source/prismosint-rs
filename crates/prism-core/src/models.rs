use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::error::{PrismError, Result};
use crate::http::{HttpResponseData, SafeHttpClient};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityType {
    Username,
    Email,
    Phone,
    Domain,
    FullName,
    PersonAlias,
    AvatarHash,
    Url,
    Document,
    Ip,
    GeoPlace,
    BreachFlag,
    MetadataLeak,
}

impl EntityType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Username => "username",
            Self::Email => "email",
            Self::Phone => "phone",
            Self::Domain => "domain",
            Self::FullName => "full_name",
            Self::PersonAlias => "person_alias",
            Self::AvatarHash => "avatar_hash",
            Self::Url => "url",
            Self::Document => "document",
            Self::Ip => "ip",
            Self::GeoPlace => "geo_place",
            Self::BreachFlag => "breach_flag",
            Self::MetadataLeak => "metadata_leak",
        }
    }

    pub const ALL: &'static [EntityType] = &[
        Self::Username,
        Self::Email,
        Self::Phone,
        Self::Domain,
        Self::FullName,
        Self::PersonAlias,
        Self::AvatarHash,
        Self::Url,
        Self::Document,
        Self::Ip,
        Self::GeoPlace,
        Self::BreachFlag,
        Self::MetadataLeak,
    ];
}

impl fmt::Display for EntityType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EntityType {
    type Err = PrismError;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "username" => Ok(Self::Username),
            "email" => Ok(Self::Email),
            "phone" => Ok(Self::Phone),
            "domain" => Ok(Self::Domain),
            "full_name" | "name" => Ok(Self::FullName),
            "person_alias" | "alias" => Ok(Self::PersonAlias),
            "avatar_hash" => Ok(Self::AvatarHash),
            "url" => Ok(Self::Url),
            "document" | "doc" => Ok(Self::Document),
            "ip" => Ok(Self::Ip),
            "geo_place" | "place" => Ok(Self::GeoPlace),
            "breach_flag" => Ok(Self::BreachFlag),
            "metadata_leak" => Ok(Self::MetadataLeak),
            other => Err(PrismError::InvalidInput(format!(
                "unknown entity type '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Confirmed,
    Candidate,
    Conflicting,
    NotFound,
    RateLimited,
    Blocked,
    Error,
    Skipped,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Candidate => "candidate",
            Self::Conflicting => "conflicting",
            Self::NotFound => "not_found",
            Self::RateLimited => "rate_limited",
            Self::Blocked => "blocked",
            Self::Error => "error",
            Self::Skipped => "skipped",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Verdict {
    type Err = PrismError;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "confirmed" => Ok(Self::Confirmed),
            "candidate" => Ok(Self::Candidate),
            "conflicting" => Ok(Self::Conflicting),
            "not_found" => Ok(Self::NotFound),
            "rate_limited" => Ok(Self::RateLimited),
            "blocked" => Ok(Self::Blocked),
            "error" => Ok(Self::Error),
            "skipped" => Ok(Self::Skipped),
            other => Err(PrismError::InvalidInput(format!(
                "unknown verdict '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TriageState {
    #[default]
    Unreviewed,
    Accepted,
    Rejected,
    Pinned,
}

impl TriageState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unreviewed => "unreviewed",
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Pinned => "pinned",
        }
    }
}

impl fmt::Display for TriageState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TriageState {
    type Err = PrismError;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "unreviewed" => Ok(Self::Unreviewed),
            "accepted" => Ok(Self::Accepted),
            "rejected" => Ok(Self::Rejected),
            "pinned" => Ok(Self::Pinned),
            other => Err(PrismError::InvalidInput(format!(
                "unknown triage state '{other}' (expected unreviewed|accepted|rejected|pinned)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeRelation {
    Owns,
    PivotsTo,
    SharesAvatar,
    Mentions,
    RegisteredOn,
    ConflictsWith,
}

impl EdgeRelation {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Owns => "owns",
            Self::PivotsTo => "pivots_to",
            Self::SharesAvatar => "shares_avatar",
            Self::Mentions => "mentions",
            Self::RegisteredOn => "registered_on",
            Self::ConflictsWith => "conflicts_with",
        }
    }
}

impl fmt::Display for EdgeRelation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EdgeRelation {
    type Err = PrismError;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "owns" => Ok(Self::Owns),
            "pivots_to" => Ok(Self::PivotsTo),
            "shares_avatar" => Ok(Self::SharesAvatar),
            "mentions" => Ok(Self::Mentions),
            "registered_on" => Ok(Self::RegisteredOn),
            "conflicts_with" => Ok(Self::ConflictsWith),
            other => Err(PrismError::InvalidInput(format!(
                "unknown relation '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = PrismError;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            other => Err(PrismError::InvalidInput(format!(
                "unknown severity '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Pending,
    Running,
    Completed,
    Failed,
    Cancelled,
}

impl ScanStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

impl fmt::Display for ScanStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

pub fn normalize_entity_value(entity_type: EntityType, value: &str) -> String {
    let cleaned = value.split_whitespace().collect::<Vec<_>>().join(" ");
    match entity_type {
        EntityType::Username
        | EntityType::Email
        | EntityType::Domain
        | EntityType::AvatarHash
        | EntityType::Ip => cleaned.to_lowercase(),
        EntityType::Phone => {
            let digits: String = cleaned.chars().filter(|c| c.is_ascii_digit()).collect();
            if cleaned.starts_with('+') {
                format!("+{digits}")
            } else {
                digits
            }
        }
        EntityType::Url => cleaned.trim_end_matches('/').to_string(),
        _ => cleaned.to_lowercase(),
    }
}

pub fn make_entity_id(entity_type: EntityType, normalized_value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("{}:{}", entity_type.as_str(), normalized_value));
    let digest = hex::encode(hasher.finalize());
    format!("ent_{}", &digest[..16])
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entity {
    pub id: String,
    pub entity_type: EntityType,
    pub value: String,
    pub normalized_value: String,
    pub depth: u32,
    pub source_observation_id: Option<String>,
    pub attributes: BTreeMap<String, Value>,
    #[serde(default)]
    pub triage_state: TriageState,
}

impl Entity {
    pub fn new(entity_type: EntityType, value: impl Into<String>, depth: u32) -> Self {
        let value = value.into();
        let normalized_value = normalize_entity_value(entity_type, &value);
        let id = make_entity_id(entity_type, &normalized_value);
        Self {
            id,
            entity_type,
            value,
            normalized_value,
            depth,
            source_observation_id: None,
            attributes: BTreeMap::new(),
            triage_state: TriageState::Unreviewed,
        }
    }

    pub fn canonical_key(&self) -> (EntityType, String) {
        (self.entity_type, self.normalized_value.clone())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Evidence {
    pub matched_marker: Option<String>,
    pub negative_marker_absent: Option<bool>,
    pub http_status: Option<u16>,
    pub final_url: Option<String>,
    pub title: Option<String>,
    pub display_name: Option<String>,
    pub bio: Option<String>,
    pub avatar_url: Option<String>,
    pub recovery_hint: Option<String>,
    pub source_location: Option<String>,
    #[serde(default)]
    pub extracted_links: Vec<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
    pub raw_snippet: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Observation {
    pub id: String,
    pub scan_id: String,
    pub module: String,
    pub source_tool: String,
    pub input_entity_id: String,
    pub entity_type: EntityType,
    pub value: String,
    pub url: Option<String>,
    pub verdict: Verdict,
    pub confidence_score: f64,
    pub evidence: Evidence,
    pub timestamp: DateTime<Utc>,
    pub diagnostic_reason: String,
}

impl Observation {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        scan_id: impl Into<String>,
        module: impl Into<String>,
        input_entity_id: impl Into<String>,
        entity_type: EntityType,
        value: impl Into<String>,
        verdict: Verdict,
        confidence_score: f64,
        diagnostic_reason: impl Into<String>,
    ) -> Self {
        let short = Uuid::new_v4().simple().to_string();
        Self {
            id: format!("obs_{}", &short[..16]),
            scan_id: scan_id.into(),
            module: module.into(),
            source_tool: "prismosint".to_string(),
            input_entity_id: input_entity_id.into(),
            entity_type,
            value: value.into(),
            url: None,
            verdict,
            confidence_score: confidence_score.clamp(0.0, 1.0),
            evidence: Evidence::default(),
            timestamp: Utc::now(),
            diagnostic_reason: diagnostic_reason.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Edge {
    pub source_id: String,
    pub target_id: String,
    pub relation: EdgeRelation,
    pub weight: f64,
    pub verified: bool,
}

impl Edge {
    pub fn new(
        source_id: impl Into<String>,
        target_id: impl Into<String>,
        relation: EdgeRelation,
        weight: f64,
        verified: bool,
    ) -> Result<Self> {
        let source_id = source_id.into();
        let target_id = target_id.into();
        if source_id == target_id {
            return Err(PrismError::InvalidInput(
                "self-loop edges are not permitted".to_string(),
            ));
        }
        Ok(Self {
            source_id,
            target_id,
            relation,
            weight: weight.clamp(0.0, 1.0),
            verified,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticReport {
    pub module: String,
    pub entity_id: String,
    pub target_url: Option<String>,
    pub verdict: Verdict,
    #[serde(default)]
    pub matched_checks: Vec<String>,
    #[serde(default)]
    pub failed_checks: Vec<String>,
    pub http_status: Option<u16>,
    pub elapsed_ms: f64,
    pub raw_excerpt: Option<String>,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelationFinding {
    pub id: String,
    pub scan_id: String,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence_score: f64,
    pub description: String,
    #[serde(default)]
    pub matched_observation_ids: Vec<String>,
    #[serde(default)]
    pub matched_entity_ids: Vec<String>,
    pub suggested_pivot: Option<String>,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    pub scan_id: String,
    pub seeds: Vec<Entity>,
    pub max_depth: u32,
    pub max_pivots: usize,
    pub max_total_tasks: usize,
    pub concurrency: usize,
    pub per_host_rps: f64,
    pub timeout_seconds: f64,
    #[serde(default = "default_bridge_timeout")]
    pub bridge_timeout_seconds: f64,
    #[serde(default = "default_per_site_timeout")]
    pub per_site_timeout_seconds: f64,
    #[serde(default)]
    pub has_custom_rules: bool,
    pub allow_loud: bool,
    pub allow_candidate_pivots: bool,
    pub enabled_modules: Option<Vec<String>>,
    pub disabled_modules: Vec<String>,
    pub excludes: BTreeSet<String>,
    pub category_filter: Option<String>,
    pub proxy_url: Option<String>,
    pub dry_run: bool,
    pub default_phone_region: String,
}

fn default_bridge_timeout() -> f64 {
    180.0
}

fn default_per_site_timeout() -> f64 {
    15.0
}

impl ScanConfig {
    pub fn new(seeds: Vec<Entity>) -> Self {
        let short = Uuid::new_v4().simple().to_string();
        Self {
            scan_id: format!("scan_{}", &short[..12]),
            seeds,
            max_depth: 2,
            max_pivots: 50,
            max_total_tasks: 500,
            concurrency: 8,
            per_host_rps: 2.0,
            timeout_seconds: 10.0,
            bridge_timeout_seconds: 180.0,
            per_site_timeout_seconds: 15.0,
            has_custom_rules: false,
            allow_loud: false,
            allow_candidate_pivots: false,
            enabled_modules: None,
            disabled_modules: Vec::new(),
            excludes: BTreeSet::new(),
            category_filter: None,
            proxy_url: None,
            dry_run: false,
            default_phone_region: "US".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub scan_id: String,
    pub status: ScanStatus,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub counts_by_verdict: BTreeMap<String, usize>,
    pub entity_count: usize,
    pub observation_count: usize,
    pub edge_count: usize,
    pub correlation_count: usize,
    pub skipped_loud_modules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanEvent {
    pub event: String,
    pub scan_id: String,
    pub data: Value,
}

pub struct ScanContext {
    pub config: ScanConfig,
    pub http_client: Option<SafeHttpClient>,
    pub event_tx: Option<broadcast::Sender<ScanEvent>>,
    env_vars: BTreeMap<String, String>,
}

impl ScanContext {
    pub fn new(
        config: ScanConfig,
        http_client: Option<SafeHttpClient>,
        event_tx: Option<broadcast::Sender<ScanEvent>>,
    ) -> Self {
        let env_vars = std::env::vars().collect();
        Self {
            config,
            http_client,
            event_tx,
            env_vars,
        }
    }

    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env_vars.insert(key.into(), value.into());
        self
    }

    pub fn scan_id(&self) -> &str {
        &self.config.scan_id
    }

    pub fn get_secret(&self, name: &str) -> Option<&str> {
        self.env_vars
            .get(name)
            .map(String::as_str)
            .filter(|v| !v.trim().is_empty())
    }

    pub async fn fetch(
        &self,
        url: &str,
        method: &str,
        headers: Option<&BTreeMap<String, String>>,
        body: Option<Vec<u8>>,
        max_bytes: Option<usize>,
    ) -> Result<HttpResponseData> {
        let client = self
            .http_client
            .as_ref()
            .ok_or_else(|| PrismError::Transport("no HTTP transport configured".to_string()))?;
        client
            .request(url, method, headers, body, true, max_bytes)
            .await
    }

    pub fn emit(&self, event: &str, data: Value) {
        if let Some(tx) = &self.event_tx {
            let _ = tx.send(ScanEvent {
                event: event.to_string(),
                scan_id: self.config.scan_id.clone(),
                data,
            });
        }
    }
}

#[async_trait]
pub trait ModuleContract: Send + Sync {
    fn name(&self) -> &'static str;
    fn categories(&self) -> &'static [&'static str];
    fn input_types(&self) -> &'static [EntityType];
    fn output_types(&self) -> &'static [EntityType];
    fn is_loud(&self) -> bool {
        false
    }
    fn requires_api_key(&self) -> bool {
        false
    }
    fn description(&self) -> &'static str {
        ""
    }
    async fn run(&self, entity: &Entity, ctx: &ScanContext) -> Vec<Observation>;
    async fn diagnose(&self, entity: &Entity, ctx: &ScanContext) -> DiagnosticReport;
}
