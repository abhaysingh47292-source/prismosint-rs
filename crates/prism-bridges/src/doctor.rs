use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::find_binary;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub category: String,
    pub status: String,
    pub detail: String,
    pub hint: String,
}

pub fn run_doctor(check_ollama: bool) -> Vec<DoctorCheck> {
    let mut checks = vec![DoctorCheck {
        name: "rustc".to_string(),
        category: "runtime".to_string(),
        status: "ok".to_string(),
        detail: format!("PrismOSINT Rust Core v{}", env!("CARGO_PKG_VERSION")),
        hint: String::new(),
    }];

    for (bin, hint) in [
        ("maigret", "Optional external username CLI bridge"),
        (
            "user-scanner",
            "Optional external username/email CLI bridge",
        ),
        ("sherlock", "Optional external social CLI bridge"),
        ("phonsint", "Optional passive phone CLI bridge"),
    ] {
        match find_binary(bin) {
            Some(path) => checks.push(DoctorCheck {
                name: bin.to_string(),
                category: "cli_bridge".to_string(),
                status: "ok".to_string(),
                detail: path.display().to_string(),
                hint: String::new(),
            }),
            None => checks.push(DoctorCheck {
                name: bin.to_string(),
                category: "cli_bridge".to_string(),
                status: "optional_missing".to_string(),
                detail: "not found on PATH".to_string(),
                hint: hint.to_string(),
            }),
        }
    }

    if check_ollama {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(2))
            .build();
        let reachable = client
            .ok()
            .and_then(|c| c.get("http://127.0.0.1:11434/api/tags").send().ok())
            .map(|r| r.status().is_success())
            .unwrap_or(false);
        checks.push(DoctorCheck {
            name: "ollama".to_string(),
            category: "llm".to_string(),
            status: if reachable { "ok" } else { "optional_missing" }.to_string(),
            detail: if reachable {
                "reachable at http://127.0.0.1:11434".to_string()
            } else {
                "not running on http://127.0.0.1:11434".to_string()
            },
            hint: "Start Ollama locally for opt-in offline triage briefs.".to_string(),
        });
    } else {
        checks.push(DoctorCheck {
            name: "ollama".to_string(),
            category: "llm".to_string(),
            status: "optional_missing".to_string(),
            detail: "skipped (offline mode; pass --check-ollama to probe)".to_string(),
            hint: "Local-only loopback probe (127.0.0.1:11434).".to_string(),
        });
    }

    checks
}
