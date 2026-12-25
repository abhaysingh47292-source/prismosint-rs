pub mod doctor;
pub mod parsers;

use std::path::{Path, PathBuf};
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

/// Builds the exact verified CLI argv vector for each optional bridge binary.
/// Pure function so automated tests can assert exact flags without spawning processes.
pub fn build_bridge_args(
    binary: &str,
    entity: &Entity,
    region: &str,
    tmpdir: &Path,
    per_site_timeout_secs: u64,
    allow_loud: bool,
) -> (Vec<String>, Option<PathBuf>) {
    let per_site = per_site_timeout_secs.clamp(5, 60).to_string();
    match binary {
        "phonsint" => {
            let out_file = tmpdir.join("phonsint_report.json");
            let mut args = vec![
                "-p".to_string(),
                entity.value.clone(),
                "-r".to_string(),
                if region.trim().is_empty() {
                    "US".to_string()
                } else {
                    region.trim().to_ascii_uppercase()
                },
                "-f".to_string(),
                "json".to_string(),
                "-o".to_string(),
                out_file.display().to_string(),
                "--all".to_string(),
                "-t".to_string(),
                per_site,
            ];
            if allow_loud {
                args.push("--allow-loud".to_string());
            }
            (args, Some(out_file))
        }
        "maigret" => {
            let args = vec![
                entity.value.clone(),
                "-J".to_string(),
                "simple".to_string(),
                "-fo".to_string(),
                tmpdir.display().to_string(),
                "--timeout".to_string(),
                per_site,
                "--no-progressbar".to_string(),
                "--no-color".to_string(),
                "--no-autoupdate".to_string(),
            ];
            (args, None)
        }
        "user-scanner" => {
            let out_file = tmpdir.join("user_scanner_report.json");
            let flag = if entity.entity_type == EntityType::Email {
                "-e"
            } else {
                "-u"
            };
            let mut args = vec![
                flag.to_string(),
                entity.value.clone(),
                "-f".to_string(),
                "json".to_string(),
                "-o".to_string(),
                out_file.display().to_string(),
                "-t".to_string(),
                per_site,
                "-C".to_string(),
                "20".to_string(),
            ];
            if allow_loud {
                args.push("--allow-loud".to_string());
            }
            (args, Some(out_file))
        }
        "sherlock" => {
            // Sherlock uses -j/--json to LOAD a site manifest, NOT to export JSON.
            let args = vec![
                entity.value.clone(),
                "--csv".to_string(),
                "--folderoutput".to_string(),
                tmpdir.display().to_string(),
                "--no-color".to_string(),
                "--timeout".to_string(),
                per_site,
                "--local".to_string(),
            ];
            (args, None)
        }
        _ => (Vec::new(), None),
    }
}

fn collect_temp_outputs(tmpdir: &Path, preferred_file: Option<&Path>) -> String {
    let mut parts = Vec::new();
    if let Some(p) = preferred_file {
        if p.is_file() {
            if let Ok(txt) = std::fs::read_to_string(p) {
                parts.push(txt);
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir(tmpdir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if preferred_file == Some(path.as_path()) || !path.is_file() {
                continue;
            }
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(ext.as_str(), "json" | "csv" | "txt") {
                if let Ok(txt) = std::fs::read_to_string(&path) {
                    parts.push(txt);
                }
            }
        }
    }
    parts.join("\n")
}

async fn run_command_sandboxed(
    bin: &PathBuf,
    args: &[String],
    wall_timeout_secs: f64,
    workdir: &Path,
) -> (Option<i32>, String, String, bool) {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .current_dir(workdir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return (
                None,
                String::new(),
                format!("failed to spawn '{}': {e}", bin.display()),
                false,
            );
        }
    };
    match tokio::time::timeout(
        Duration::from_secs_f64(wall_timeout_secs.max(1.0)),
        child.wait_with_output(),
    )
    .await
    {
        Ok(Ok(output)) => (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
            false,
        ),
        Ok(Err(e)) => (None, String::new(), format!("wait failed: {e}"), false),
        Err(_) => (
            None,
            String::new(),
            format!("timed out after {wall_timeout_secs:.1}s (process killed; partial output salvaged if present)"),
            true,
        ),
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

pub fn select_bridge_modules(selection: &[String]) -> Vec<Arc<dyn ModuleContract>> {
    if selection.is_empty() {
        return default_bridge_modules();
    }
    let lowered: Vec<String> = selection
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if lowered.iter().any(|s| s == "all") {
        return default_bridge_modules();
    }
    let mut out: Vec<Arc<dyn ModuleContract>> = Vec::new();
    for item in lowered {
        match item.as_str() {
            "maigret" | "maigret_bridge" => out.push(Arc::new(CliBridgeModule::maigret())),
            "user-scanner" | "user_scanner" | "user_scanner_bridge" => {
                out.push(Arc::new(CliBridgeModule::user_scanner()))
            }
            "sherlock" | "sherlock_bridge" => out.push(Arc::new(CliBridgeModule::sherlock())),
            "phonsint" | "phonsint_bridge" => out.push(Arc::new(CliBridgeModule::phonsint())),
            _ => {}
        }
    }
    out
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
        "Optional sandboxed external CLI bridge (shell=false, temp dir, configurable wall timeout, partial salvage)."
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

        let per_site = ctx.config.per_site_timeout_seconds.round() as u64;
        let wall_timeout = ctx.config.bridge_timeout_seconds.max(10.0);
        let (args, out_file) = build_bridge_args(
            self.binary,
            entity,
            &ctx.config.default_phone_region,
            tmp.path(),
            per_site,
            ctx.config.allow_loud,
        );

        let (code, stdout, stderr, timed_out) =
            run_command_sandboxed(&bin, &args, wall_timeout, tmp.path()).await;

        let file_text = collect_temp_outputs(tmp.path(), out_file.as_deref());
        let combined = format!("{file_text}\n{stdout}\n{stderr}");

        let mut parsed = match self.binary {
            "maigret" => parse_maigret_output(ctx.scan_id(), &entity.id, &combined),
            "user-scanner" => parse_user_scanner_output(ctx.scan_id(), &entity.id, &combined),
            "sherlock" => parse_sherlock_output(ctx.scan_id(), &entity.id, &combined),
            "phonsint" => {
                parse_phonsint_output(ctx.scan_id(), &entity.id, &entity.value, &combined)
            }
            _ => Vec::new(),
        };

        if timed_out {
            let salvaged = parsed.len();
            let mut warn_obs = Observation::new(
                ctx.scan_id(),
                self.name,
                &entity.id,
                entity.entity_type,
                &entity.value,
                Verdict::Error,
                0.0,
                format!(
                    "{} hit wall timeout ({wall_timeout:.0}s); salvaged {salvaged} partial observation(s).",
                    self.binary
                ),
            );
            warn_obs.source_tool = self.binary.to_string();
            warn_obs.evidence.raw_snippet = Some(
                redact_secrets(&clean_cli_output(&stderr))
                    .chars()
                    .take(400)
                    .collect(),
            );
            parsed.push(warn_obs);
        } else if parsed.is_empty()
            && (code != Some(0) || combined.contains("Traceback (most recent call last)"))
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
                format!(
                    "{} exited with code {}: {excerpt}",
                    self.binary,
                    code.map(|c| c.to_string())
                        .unwrap_or_else(|| "none".to_string())
                ),
            );
            obs.source_tool = self.binary.to_string();
            obs.evidence.raw_snippet = Some(excerpt);
            parsed.push(obs);
        }
        parsed
    }

    async fn diagnose(&self, entity: &Entity, ctx: &ScanContext) -> DiagnosticReport {
        let found = find_binary(self.binary);
        let tmp = PathBuf::from("/tmp/prismosint_diag");
        let (argv, _) = build_bridge_args(
            self.binary,
            entity,
            &ctx.config.default_phone_region,
            &tmp,
            ctx.config.per_site_timeout_seconds.round() as u64,
            ctx.config.allow_loud,
        );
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
            raw_excerpt: Some(format!("{} {}", self.binary, argv.join(" "))),
            notes: "Executes strictly with shell=false, sandboxed tempdir, configurable wall timeout, and partial salvage.".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exact_bridge_argv_vectors() {
        let tmp = PathBuf::from("/tmp/prism_test");
        let phone = Entity::new(EntityType::Phone, "+919876543210", 0);
        let (ph_args, ph_out) = build_bridge_args("phonsint", &phone, "IN", &tmp, 12, false);
        assert!(ph_args.contains(&"-p".to_string()));
        assert!(ph_args.contains(&"-r".to_string()) && ph_args.contains(&"IN".to_string()));
        assert!(ph_args.contains(&"-f".to_string()) && ph_args.contains(&"json".to_string()));
        assert!(ph_args.contains(&"-o".to_string()));
        assert!(ph_args.contains(&"--all".to_string()));
        assert!(ph_args.contains(&"-t".to_string()) && ph_args.contains(&"12".to_string()));
        assert!(!ph_args.contains(&"--json".to_string()));
        assert!(!ph_args.contains(&"--allow-loud".to_string()));
        assert!(ph_out.is_some());

        let user = Entity::new(EntityType::Username, "johndoe", 0);
        let (mg_args, _) = build_bridge_args("maigret", &user, "US", &tmp, 15, false);
        assert!(mg_args.contains(&"-J".to_string()) && mg_args.contains(&"simple".to_string()));
        assert!(mg_args.contains(&"-fo".to_string()));
        assert!(mg_args.contains(&"--timeout".to_string()));
        assert!(mg_args.contains(&"--no-autoupdate".to_string()));

        let (us_args, us_out) = build_bridge_args("user-scanner", &user, "US", &tmp, 10, false);
        assert_eq!(us_args[0], "-u");
        assert!(us_args.contains(&"-f".to_string()) && us_args.contains(&"json".to_string()));
        assert!(us_args.contains(&"-o".to_string()));
        assert!(us_args.contains(&"-C".to_string()));
        assert!(!us_args.contains(&"--allow-loud".to_string()));
        assert!(us_out.is_some());

        let email = Entity::new(EntityType::Email, "johndoe@example.org", 0);
        let (use_args, _) = build_bridge_args("user-scanner", &email, "US", &tmp, 10, false);
        assert_eq!(use_args[0], "-e");

        let (sh_args, _) = build_bridge_args("sherlock", &user, "US", &tmp, 15, false);
        assert!(sh_args.contains(&"--csv".to_string()));
        assert!(sh_args.contains(&"--folderoutput".to_string()));
        assert!(sh_args.contains(&"--no-color".to_string()));
        assert!(sh_args.contains(&"--timeout".to_string()));
        assert!(sh_args.contains(&"--local".to_string()));
        assert!(!sh_args.contains(&"--json".to_string()));
    }

    #[test]
    fn test_validate_cli_seed_blocks_injection() {
        assert!(validate_cli_seed("--exec=evil").is_err());
        assert!(validate_cli_seed("bad\nseed").is_err());
        assert!(validate_cli_seed("johndoe").is_ok());
    }

    #[test]
    fn test_partial_output_salvage_and_messy_outputs() {
        let dir = tempfile::tempdir().unwrap();
        let partial = dir.path().join("user_scanner_report.json");
        std::fs::write(&partial, r#"{"url": "https://gitcode.example/johndoe"}"#).unwrap();
        let salvaged = collect_temp_outputs(dir.path(), Some(&partial));
        assert!(salvaged.contains("https://gitcode.example/johndoe"));

        let maigret_raw = "\x1b[32m[+]\x1b[0m KeyError: 'profile'\nhttps://gitcode.example/johndoe\nTraceback (most recent call last): token=secret99\n";
        let m_obs = parse_maigret_output("s", "e", maigret_raw);
        assert!(m_obs
            .iter()
            .any(|o| o.url.as_deref() == Some("https://gitcode.example/johndoe")));
        assert!(m_obs
            .iter()
            .all(|o| !o.diagnostic_reason.contains("secret99")));

        let us_raw = "Visit https://proxy-seller.com/?ref=123\nhttps://user-scanner.app/pro\nhttps://rapidproxy.io/deal\n[FOUND] https://devhub.example/johndoe\n";
        let us_obs = parse_user_scanner_output("s", "e", us_raw);
        assert_eq!(us_obs.len(), 1);

        let sh_raw = "OSINTSearch sponsored link https://osintsearch.example/ad\nGitCode,https://gitcode.example/johndoe,Claimed\n";
        let sh_obs = parse_sherlock_output("s", "e", sh_raw);
        assert_eq!(sh_obs.len(), 1);

        let ph_raw = "HTTP 405 Method Not Allowed on recovery endpoint\n";
        let ph_obs = parse_phonsint_output("s", "e", "+15551234567", ph_raw);
        assert_eq!(ph_obs[0].verdict, Verdict::Blocked);
    }

    #[test]
    fn test_structured_json_bridge_parsing_and_noise_filter() {
        let mg_json = r#"{
            "GitCode": {
                "url_user": "https://gitcode.example/johndoe",
                "http_status": 200,
                "status": {"status": "Claimed", "ids": {"fullname": "John Doe", "bio": "OSINT dev"}}
            },
            "NoiseDocs": {
                "url_user": "https://maigret.readthedocs.io/en/latest/",
                "status": {"status": "Claimed"}
            }
        }"#;
        let mg_obs = parse_maigret_output("s", "e", mg_json);
        assert_eq!(mg_obs.len(), 1);
        assert_eq!(mg_obs[0].evidence.display_name.as_deref(), Some("John Doe"));
        assert_eq!(mg_obs[0].evidence.bio.as_deref(), Some("OSINT dev"));

        let us_json = r#"{
            "results": [
                {"platform": "DevHub", "url": "https://devhub.example/johndoe", "status": "Found"},
                {"platform": "Ghost", "url": "https://ghost.example/johndoe", "status": "Not Found"},
                {"platform": "Sponsor", "url": "https://proxy-seller.com/deal", "status": "Found"}
            ]
        }"#;
        let us_obs = parse_user_scanner_output("s", "e", us_json);
        assert_eq!(us_obs.len(), 1);
        assert_eq!(
            us_obs[0].url.as_deref(),
            Some("https://devhub.example/johndoe")
        );

        let ph_json = r#"[
            {"module": "SampleMail", "status": "registered", "recovery_hint": "j***@example.org"},
            {"module": "BlockedSite", "status": "error", "http_status": 405, "reason": "Method Not Allowed"}
        ]"#;
        let ph_obs = parse_phonsint_output("s", "e", "+919876543210", ph_json);
        assert_eq!(ph_obs.len(), 2);
        assert_eq!(
            ph_obs[0].evidence.recovery_hint.as_deref(),
            Some("j***@example.org")
        );
        assert_eq!(ph_obs[1].verdict, Verdict::Blocked);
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
