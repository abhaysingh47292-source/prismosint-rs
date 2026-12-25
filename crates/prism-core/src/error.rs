use thiserror::Error;

#[derive(Debug, Error)]
pub enum PrismError {
    #[error("Module '{module}' is classified as LOUD and blocked by default ({reason}). Pass --allow-loud only with explicit authorization.")]
    LoudModuleBlocked { module: String, reason: String },

    #[error("SSRF guard blocked '{url}': {reason}")]
    SsrfBlocked { url: String, reason: String },

    #[error("dns_unresolved for '{url}': {reason}")]
    DnsUnresolved { url: String, reason: String },

    #[error("Circuit breaker is open for host '{0}'")]
    CircuitOpen(String),

    #[error("Rule validation failed: {0}")]
    RuleValidation(String),

    #[error("Transport error: {0}")]
    Transport(String),

    #[error("Storage error: {0}")]
    Storage(#[from] rusqlite::Error),

    #[error("Serialization error: {0}")]
    SerdeJson(#[from] serde_json::Error),

    #[error("YAML error: {0}")]
    SerdeYaml(#[from] serde_yaml::Error),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("ZIP safety limit exceeded: {0}")]
    ZipLimit(String),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Scan '{0}' not found")]
    NotFound(String),
}

pub type Result<T> = std::result::Result<T, PrismError>;
