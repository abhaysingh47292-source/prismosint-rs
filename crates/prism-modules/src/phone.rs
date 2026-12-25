use async_trait::async_trait;
use prism_core::{
    DiagnosticReport, Entity, EntityType, ModuleContract, Observation, ScanContext, Verdict,
};
use serde_json::Value;

pub struct PhoneAnalyzerModule;

fn infer_region(e164: &str, default_region: &str) -> (&'static str, &'static str) {
    if e164.starts_with("+1") {
        ("US/CA", "NANP (+1)")
    } else if e164.starts_with("+91") {
        ("IN", "India (+91)")
    } else if e164.starts_with("+44") {
        ("GB", "United Kingdom (+44)")
    } else if e164.starts_with("+49") {
        ("DE", "Germany (+49)")
    } else if e164.starts_with("+33") {
        ("FR", "France (+33)")
    } else if e164.starts_with("+81") {
        ("JP", "Japan (+81)")
    } else if e164.starts_with("+61") {
        ("AU", "Australia (+61)")
    } else if default_region.eq_ignore_ascii_case("IN") {
        ("IN", "Default region IN")
    } else {
        ("ZZ", "Unknown calling code")
    }
}

pub fn normalize_e164_offline(
    raw: &str,
    default_region: &str,
) -> Option<(String, &'static str, &'static str)> {
    let trimmed = raw.trim();
    let has_plus = trimmed.starts_with('+');
    let digits: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
    if !(7..=15).contains(&digits.len()) {
        return None;
    }
    let e164 = if has_plus {
        format!("+{digits}")
    } else if default_region.eq_ignore_ascii_case("IN") && digits.len() == 10 {
        format!("+91{digits}")
    } else if default_region.eq_ignore_ascii_case("US") && digits.len() == 10 {
        format!("+1{digits}")
    } else {
        format!("+{digits}")
    };
    let (region, label) = infer_region(&e164, default_region);
    Some((e164, region, label))
}

#[async_trait]
impl ModuleContract for PhoneAnalyzerModule {
    fn name(&self) -> &'static str {
        "phone_analyzer"
    }
    fn categories(&self) -> &'static [&'static str] {
        &["phone", "offline"]
    }
    fn input_types(&self) -> &'static [EntityType] {
        &[EntityType::Phone]
    }
    fn output_types(&self) -> &'static [EntityType] {
        &[EntityType::Phone, EntityType::GeoPlace]
    }
    fn description(&self) -> &'static str {
        "Strictly offline E.164 normalization and region metadata (no recovery/OTP probes)."
    }

    async fn run(&self, entity: &Entity, ctx: &ScanContext) -> Vec<Observation> {
        let Some((e164, region, label)) =
            normalize_e164_offline(&entity.value, &ctx.config.default_phone_region)
        else {
            return vec![Observation::new(
                ctx.scan_id(),
                self.name(),
                &entity.id,
                EntityType::Phone,
                &entity.value,
                Verdict::NotFound,
                0.0,
                "Invalid phone format (expected 7–15 digits).",
            )];
        };

        let mut obs = Observation::new(
            ctx.scan_id(),
            self.name(),
            &entity.id,
            EntityType::Phone,
            &e164,
            Verdict::Candidate,
            0.78,
            format!(
                "Offline E.164 parse: {label}. Honest ceiling: public passive tools cannot extract private or unlinked usernames from a phone number alone."
            ),
        );
        obs.evidence.matched_marker = Some("e164-offline".to_string());
        obs.evidence.negative_marker_absent = Some(true);
        obs.evidence
            .metadata
            .insert("region_code".to_string(), Value::String(region.to_string()));
        obs.evidence
            .metadata
            .insert("region_label".to_string(), Value::String(label.to_string()));
        vec![obs]
    }

    async fn diagnose(&self, entity: &Entity, ctx: &ScanContext) -> DiagnosticReport {
        let ok = normalize_e164_offline(&entity.value, &ctx.config.default_phone_region).is_some();
        DiagnosticReport {
            module: self.name().to_string(),
            entity_id: entity.id.clone(),
            target_url: None,
            verdict: if ok {
                Verdict::Confirmed
            } else {
                Verdict::NotFound
            },
            matched_checks: if ok {
                vec!["valid E.164 digit length".to_string()]
            } else {
                vec![]
            },
            failed_checks: if ok {
                vec![]
            } else {
                vec!["invalid phone length".to_string()]
            },
            http_status: None,
            elapsed_ms: 0.1,
            raw_excerpt: None,
            notes: "Pure offline normalization; zero network or OTP/recovery traffic.".to_string(),
        }
    }
}

/// Clean-room LOUD_MODULES stub demonstrating the silent-by-default OPSEC gate.
pub struct PhoneLoudRecoveryStub;

#[async_trait]
impl ModuleContract for PhoneLoudRecoveryStub {
    fn name(&self) -> &'static str {
        "phone_sms_recovery"
    }
    fn categories(&self) -> &'static [&'static str] {
        &["phone", "loud"]
    }
    fn input_types(&self) -> &'static [EntityType] {
        &[EntityType::Phone, EntityType::Username]
    }
    fn output_types(&self) -> &'static [EntityType] {
        &[EntityType::Phone]
    }
    fn is_loud(&self) -> bool {
        true
    }
    fn description(&self) -> &'static str {
        "Safety stub in LOUD_MODULES; never sends SMS, OTP, or recovery notifications."
    }
    async fn run(&self, entity: &Entity, ctx: &ScanContext) -> Vec<Observation> {
        vec![Observation::new(
            ctx.scan_id(),
            self.name(),
            &entity.id,
            entity.entity_type,
            &entity.value,
            Verdict::Skipped,
            0.0,
            "Clean-room OPSEC stub: active SMS/recovery probing is intentionally not implemented.",
        )]
    }
    async fn diagnose(&self, entity: &Entity, _ctx: &ScanContext) -> DiagnosticReport {
        DiagnosticReport {
            module: self.name().to_string(),
            entity_id: entity.id.clone(),
            target_url: None,
            verdict: Verdict::Skipped,
            matched_checks: vec![],
            failed_checks: vec!["active recovery disabled by design".to_string()],
            http_status: None,
            elapsed_ms: 0.0,
            raw_excerpt: None,
            notes: "Listed in LOUD_MODULES; skipped without --allow-loud.".to_string(),
        }
    }
}
