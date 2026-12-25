use once_cell::sync::Lazy;
use regex::Regex;
use std::path::{Component, Path};
use url::Url;

use crate::error::{PrismError, Result};

/// Central immutable registry of modules that could trigger SMS, email, push, or login alerts.
pub const LOUD_MODULES: &[(&str, &str)] = &[
    (
        "phone_sms_recovery",
        "May trigger an SMS verification or recovery notification.",
    ),
    (
        "phone_call_recovery",
        "May trigger an automated voice verification call.",
    ),
    (
        "email_reset_probe",
        "May send a password-reset email or security alert.",
    ),
    (
        "account_login_alert",
        "May trigger a push notification or new-login email alert.",
    ),
    (
        "whatsapp_active_probe",
        "Active contact check outside passive pre-auth scope.",
    ),
];

pub fn loud_module_reason(module_name: &str) -> Option<&'static str> {
    let lowered = module_name.trim().to_ascii_lowercase();
    LOUD_MODULES
        .iter()
        .find(|(name, _)| *name == lowered)
        .map(|(_, reason)| *reason)
}

pub fn is_loud_module(module_name: &str, declared_loud: bool) -> bool {
    declared_loud || loud_module_reason(module_name).is_some()
}

pub fn ensure_module_allowed(
    module_name: &str,
    allow_loud: bool,
    declared_loud: bool,
) -> Result<()> {
    if allow_loud {
        return Ok(());
    }
    if is_loud_module(module_name, declared_loud) {
        let reason = loud_module_reason(module_name)
            .unwrap_or("Module self-declared is_loud=true.")
            .to_string();
        return Err(PrismError::LoudModuleBlocked {
            module: module_name.to_string(),
            reason,
        });
    }
    Ok(())
}

static SECRET_PATTERNS: Lazy<Vec<(Regex, &'static str)>> = Lazy::new(|| {
    vec![
        (
            Regex::new(r#"(?i)(authorization["']?\s*[:=]\s*["']?bearer\s+)[^\s,;"']+"#).unwrap(),
            "${1}[REDACTED]",
        ),
        (
            Regex::new(r#"(?i)(x-api-key["']?\s*[:=]\s*["']?)[^\s,;"']+"#).unwrap(),
            "${1}[REDACTED]",
        ),
        (
            Regex::new(r#"(?i)(api[_-]?key["']?\s*[:=]\s*["']?)[^\s,;"'&]+"#).unwrap(),
            "${1}[REDACTED]",
        ),
        (
            Regex::new(r#"(?i)(token["']?\s*[:=]\s*["']?)[^\s,;"'&]+"#).unwrap(),
            "${1}[REDACTED]",
        ),
        (
            Regex::new(r#"(?i)(password["']?\s*[:=]\s*["']?)[^\s,;"'&]+"#).unwrap(),
            "${1}[REDACTED]",
        ),
        (
            Regex::new(r"(https?|socks5h?)://([^:/@\s]+):([^@\s]+)@").unwrap(),
            "${1}://${2}:[REDACTED]@",
        ),
    ]
});

pub fn redact_secrets(input: &str) -> String {
    let mut out = input.to_string();
    for (re, replacement) in SECRET_PATTERNS.iter() {
        out = re.replace_all(&out, *replacement).into_owned();
    }
    out
}

pub fn redact_url_userinfo(raw: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw) else {
        return raw.to_string();
    };
    if parsed.password().is_some() {
        let _ = parsed.set_password(Some("[REDACTED]"));
    }
    parsed.to_string()
}

/// Rejects path-traversal segments (`..`) or null bytes inside archive/import relative paths.
pub fn is_safe_relative_path(raw: &str) -> bool {
    if raw.is_empty() || raw.contains('\0') || raw.starts_with('/') || raw.starts_with('\\') {
        return false;
    }
    for comp in Path::new(raw).components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return false;
        }
    }
    true
}
