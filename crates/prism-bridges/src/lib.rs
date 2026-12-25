pub mod doctor;
pub mod parsers;

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use prism_core::{
    redact_secrets, DiagnosticReport, Entity, EntityType, ModuleContract, Observation, ScanContext,
    Verdict,
};
use tokio::process::Command;

pub use doctor::{run_doctor, DoctorCheck};
pub use parsers::{
    clean_cli_output, parse_maigret_output, parse_phonsint_output, parse_sherlock_output,
    parse_user_scanner_output,
};

pub fn find_binary(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn validate_cli_seed(value: &str) -> std::result::Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("empty seed".to_string());
    }
    if trimmed.starts_with('-') {
        return Err("seed must not start with '-' (option injection blocked)".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c == '\0') {
        return Err("seed contains forbidden control characters".to_string());
    }
    Ok(())
}

async fn run_command_sandboxed(
    bin: &PathBuf,
    args: &[String],
    timeout_secs: f64,
    workdir: &std::path::Path,
) -> std::result::Result<(i32, String, String), String> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .current_dir(workdir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn '{}': {e}", bin.display()))?;
    match tokio::time::timeout(
        Duration::from_secs_f64(timeout_secs.max(1.0)),
        child.wait_with_output(),
    )
    .await
    {
        Ok(Ok(output)) => Ok((
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )),
        Ok(Err(e)) => Err(format!("wait failed: {e}")),
        Err(_) => Err(format!(
            "timed out after {timeout_secs:.1}s (process killed)"
        )),
    }
}

pub struct CliBridgeModule {
    name: &'static str,
    binary: &'static str,
    inputs: &'static [EntityType],
    outputs: &'static [EntityType],
}

impl CliBridgeModule {
    pub fn maigret() -> Self {
        Self {
            name: "maigret_bridge",
            binary: "maigret",
            inputs: &[EntityType::Username],
            outputs: &[EntityType::Url],
        }
    }
    pub fn user_scanner() -> Self {
        Self {
            name: "user_scanner_bridge",
            binary: "user-scanner",
            inputs: &[EntityType::Username, EntityType::Email],
            outputs: &[EntityType::Url],
        }
    }
    pub fn sherlock() -> Self {
        Self {
            name: "sherlock_bridge",
            binary: "sherlock",
            inputs: &[EntityType::Username],
            outputs: &[EntityType::Url],
        }
    }
    pub fn phonsint() -> Self {
        Self {
            name: "phonsint_bridge",
            binary: "phonsint",
            inputs: &[EntityType::Phone],
            outputs: &[EntityType::Phone, EntityType::Url],
        }
    }
}

pub fn default_bridge_modules() -> Vec<Arc<dyn ModuleContract>> {
    vec![
        Arc::new(CliBridgeModule::maigret()),
        Arc::new(CliBridgeModule::user_scanner()),
        Arc::new(CliBridgeModule::sherlock()),
        Arc::new(CliBridgeModule::phonsint()),
    ]
}

#[async_trait]
impl ModuleContract for CliBridgeModule {
    fn name(&self) -> &'static str {
        self.name
    }
    fn categories(&self) -> &'static [&'static str] {
        &["bridge", "external"]
    }
    fn input_types(&self) -> &'static [EntityType] {
        self.inputs
    }
    fn output_types(&self) -> &'static [EntityType] {
        self.outputs
    }
    fn description(&self) -> &'static str {
        "Optional sandboxed external CLI bridge (shell=false, temp dir, timeout)."
    }

    async fn run(&self, entity: &Entity, ctx: &ScanContext) -> Vec<Observation> {
        let Some(bin) = find_binary(self.binary) else {
            return vec![Observation::new(
                ctx.scan_id(),
                self.name,
                &entity.id,
                entity.entity_type,
                &entity.value,
                Verdict::Skipped,
                0.0,
                format!(
                    "Optional external binary '{}' not found on PATH.",
                    self.binary
                ),
            )];
        };
        if let Err(reason) = validate_cli_seed(&entity.value) {
            return vec![Observation::new(
                ctx.scan_id(),
                self.name,
                &entity.id,
                entity.entity_type,
                &entity.value,
                Verdict::Error,
                0.0,
                format!("Rejected unsafe seed: {reason}"),
            )];
        }
        let Ok(tmp) = tempfile::tempdir() else {
            return vec![Observation::new(
                ctx.scan_id(),
                self.name,
                &entity.id,
                entity.entity_type,
                &entity.value,
                Verdict::Error,
                0.0,
                "Failed to allocate sandboxed temporary directory.",
            )];
        };

        let args: Vec<String> = match self.binary {
            "maigret" => vec![
                entity.value.clone(),
                "--json".to_string(),
                "simple".to_string(),
                "--folderoutput".to_string(),
                tmp.path().display().to_string(),
                "--no-progressbar".to_string(),
            ],
            "user-scanner" => {
                let flag = if entity.entity_type == EntityType::Email {
                    "--email"
                } else {
                    "--username"
                };
                vec![
                    flag.to_string(),
                    entity.value.clone(),
                    "--format".to_string(),
                    "json".to_string(),
                ]
            }
            "sherlock" => vec![
                entity.value.clone(),
                "--csv".to_string(),
                "--folderoutput".to_string(),
                tmp.path().display().to_string(),
                "--timeout".to_string(),
                "10".to_string(),
            ],
            "phonsint" => vec![entity.value.clone(), "--json".to_string()],
            _ => return vec![],
        };

        let (code, stdout, stderr) = match run_command_sandboxed(
            &bin,
            &args,
            ctx.config.timeout_seconds,
            tmp.path(),
        )
        .await
        {
            Ok(res) => res,
            Err(err) => {
                let mut obs = Observation::new(
                    ctx.scan_id(),
                    self.name,
                    &entity.id,
                    entity.entity_type,
                    &entity.value,
                    Verdict::Error,
                    0.0,
                    redact_secrets(&err),
                );
                obs.source_tool = self.binary.to_string();
                return vec![obs];
            }
        };

        let combined = format!("{stdout}\n{stderr}");
        let mut parsed = match self.binary {
            "maigret" => parse_maigret_output(ctx.scan_id(), &entity.id, &combined),
            "user-scanner" => parse_user_scanner_output(ctx.scan_id(), &entity.id, &combined),
            "sherlock" => parse_sherlock_output(ctx.scan_id(), &entity.id, &combined),
            "phonsint" => {
                parse_phonsint_output(ctx.scan_id(), &entity.id, &entity.value, &combined)
            }
            _ => Vec::new(),
        };

        if parsed.is_empty()
            && (code != 0 || combined.contains("Traceback (most recent call last)"))
        {
            let excerpt: String = redact_secrets(&clean_cli_output(&combined))
                .chars()
                .take(400)
                .collect();
            let mut obs = Observation::new(
                ctx.scan_id(),
                self.name,
                &entity.id,
                entity.entity_type,
                &entity.value,
                Verdict::Error,
                0.0,
                format!("{} exited with code {code}: {excerpt}", self.binary),
            );
            obs.source_tool = self.binary.to_string();
            obs.evidence.raw_snippet = Some(excerpt);
            parsed.push(obs);
        }
        parsed
    }

    async fn diagnose(&self, entity: &Entity, _ctx: &ScanContext) -> DiagnosticReport {
        let found = find_binary(self.binary);
        DiagnosticReport {
            module: self.name.to_string(),
            entity_id: entity.id.clone(),
            target_url: None,
            verdict: if found.is_some() {
                Verdict::Candidate
            } else {
                Verdict::Skipped
            },
            matched_checks: found
                .iter()
                .map(|p| format!("found binary at {}", p.display()))
                .collect(),
            failed_checks: if found.is_none() {
                vec![format!("'{}' not found on PATH", self.binary)]
            } else {
                vec![]
            },
            http_status: None,
            elapsed_ms: 0.0,
            raw_excerpt: None,
            notes: "Executes strictly with shell=false, sandboxed tempdir, and timeout."
                .to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_cli_seed_blocks_injection() {
        assert!(validate_cli_seed("--exec=evil").is_err());
        assert!(validate_cli_seed("bad\nseed").is_err());
        assert!(validate_cli_seed("johndoe").is_ok());
    }

    #[test]
    fn test_messy_bridge_outputs_cleaned_and_classified() {
        let maigret_raw = "\x1b[32m[+]\x1b[0m KeyError: 'profile'\nhttps://gitcode.example/johndoe\nTraceback (most recent call last): token=secret99\n";
        let m_obs = parse_maigret_output("s", "e", maigret_raw);
        assert!(m_obs
            .iter()
            .any(|o| o.url.as_deref() == Some("https://gitcode.example/johndoe")));
        assert!(m_obs
            .iter()
            .all(|o| !o.diagnostic_reason.contains("secret99")));
        assert!(m_obs.iter().any(|o| o.verdict == Verdict::Error));

        let us_raw = "Visit https://proxy-seller.com/?ref=123\nhttps://user-scanner.app/pro\nhttps://rapidproxy.io/deal\n[FOUND] https://devhub.example/johndoe\n";
        let us_obs = parse_user_scanner_output("s", "e", us_raw);
        assert_eq!(us_obs.len(), 1);
        assert_eq!(
            us_obs[0].url.as_deref(),
            Some("https://devhub.example/johndoe")
        );

        let sh_raw = "OSINTSearch sponsored link https://osintsearch.example/ad\nGitCode,https://gitcode.example/johndoe,Claimed\n";
        let sh_obs = parse_sherlock_output("s", "e", sh_raw);
        assert_eq!(sh_obs.len(), 1);
        assert_eq!(sh_obs[0].source_tool, "sherlock");

        let ph_raw = "HTTP 405 Method Not Allowed on recovery endpoint\n";
        let ph_obs = parse_phonsint_output("s", "e", "+15551234567", ph_raw);
        assert_eq!(ph_obs[0].verdict, Verdict::Blocked);
    }

    #[test]
    fn test_doctor_offline_zero_network() {
        let checks = run_doctor(false);
        assert!(checks.iter().any(|c| c.name == "rustc"));
        assert!(checks
            .iter()
            .any(|c| c.name == "ollama" && c.status == "optional_missing"));
    }
}
