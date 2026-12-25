use std::collections::BTreeSet;
use std::path::Path;

use async_trait::async_trait;
use image::imageops::FilterType;
use prism_core::{
    DiagnosticReport, Edge, EdgeRelation, Entity, EntityType, ModuleContract, Observation,
    PrismError, Result, ScanContext, Verdict, MAX_AVATAR_BYTES,
};

pub fn detect_image_magic(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 8 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.len() >= 3 && bytes.starts_with(b"\xff\xd8\xff") {
        Some("image/jpeg")
    } else if bytes.len() >= 6 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

/// Computes a 64-bit difference hash (dHash) formatted as 16 lowercase hex characters.
pub fn compute_dhash(bytes: &[u8]) -> Result<String> {
    if detect_image_magic(bytes).is_none() {
        return Err(PrismError::InvalidInput(
            "unrecognized image magic bytes".to_string(),
        ));
    }
    let img = image::load_from_memory(bytes)
        .map_err(|e| PrismError::InvalidInput(format!("image decode failed: {e}")))?;
    let gray = img.resize_exact(9, 8, FilterType::Lanczos3).to_luma8();
    let mut hash: u64 = 0;
    let mut bit = 0u32;
    for y in 0..8 {
        for x in 0..8 {
            let left = gray.get_pixel(x, y)[0];
            let right = gray.get_pixel(x + 1, y)[0];
            if left > right {
                hash |= 1_u64 << bit;
            }
            bit += 1;
        }
    }
    Ok(format!("{hash:016x}"))
}

pub fn hamming_distance(a: &str, b: &str) -> Option<u32> {
    let ha = u64::from_str_radix(a.trim(), 16).ok()?;
    let hb = u64::from_str_radix(b.trim(), 16).ok()?;
    Some((ha ^ hb).count_ones())
}

pub fn find_similar_avatars(observations: &[Observation], max_distance: u32) -> Vec<Edge> {
    let hashes: Vec<_> = observations
        .iter()
        .filter(|o| o.entity_type == EntityType::AvatarHash)
        .collect();
    let mut seen = BTreeSet::new();
    let mut edges = Vec::new();
    for i in 0..hashes.len() {
        for j in (i + 1)..hashes.len() {
            let a = hashes[i];
            let b = hashes[j];
            if a.input_entity_id == b.input_entity_id {
                continue;
            }
            if let Some(dist) = hamming_distance(&a.value, &b.value) {
                if dist <= max_distance {
                    let (src, dst) = if a.input_entity_id < b.input_entity_id {
                        (&a.input_entity_id, &b.input_entity_id)
                    } else {
                        (&b.input_entity_id, &a.input_entity_id)
                    };
                    if seen.insert((src.clone(), dst.clone())) {
                        let weight = 1.0 - (dist as f64 / 64.0);
                        if let Ok(edge) =
                            Edge::new(src, dst, EdgeRelation::SharesAvatar, weight, dist <= 4)
                        {
                            edges.push(edge);
                        }
                    }
                }
            }
        }
    }
    edges
}

pub struct AvatarHashModule;

#[async_trait]
impl ModuleContract for AvatarHashModule {
    fn name(&self) -> &'static str {
        "avatar_hash"
    }
    fn categories(&self) -> &'static [&'static str] {
        &["media", "pivot"]
    }
    fn input_types(&self) -> &'static [EntityType] {
        &[EntityType::Url]
    }
    fn output_types(&self) -> &'static [EntityType] {
        &[EntityType::AvatarHash]
    }
    fn description(&self) -> &'static str {
        "SSRF-safe avatar downloader and perceptual dHash linker."
    }

    async fn run(&self, entity: &Entity, ctx: &ScanContext) -> Vec<Observation> {
        let bytes = if Path::new(&entity.value).is_file() {
            match std::fs::read(&entity.value) {
                Ok(b) if b.len() <= MAX_AVATAR_BYTES => b,
                _ => return vec![],
            }
        } else if entity.value.starts_with("http://") || entity.value.starts_with("https://") {
            match ctx
                .fetch(&entity.value, "GET", None, None, Some(MAX_AVATAR_BYTES))
                .await
            {
                Ok(resp) => {
                    if !resp.content_type.to_ascii_lowercase().starts_with("image/")
                        && detect_image_magic(&resp.body).is_none()
                    {
                        return vec![];
                    }
                    resp.body
                }
                Err(PrismError::SsrfBlocked { reason, .. }) => {
                    return vec![Observation::new(
                        ctx.scan_id(),
                        self.name(),
                        &entity.id,
                        EntityType::AvatarHash,
                        &entity.value,
                        Verdict::Blocked,
                        0.0,
                        format!("SSRF guard blocked avatar fetch: {reason}"),
                    )];
                }
                Err(_) => return vec![],
            }
        } else {
            return vec![];
        };

        match compute_dhash(&bytes) {
            Ok(hash) => {
                let mut obs = Observation::new(
                    ctx.scan_id(),
                    self.name(),
                    &entity.id,
                    EntityType::AvatarHash,
                    &hash,
                    Verdict::Candidate,
                    0.92,
                    format!("Computed 64-bit dHash {hash} from avatar."),
                );
                obs.evidence.matched_marker = Some("dhash-computed".to_string());
                obs.evidence.negative_marker_absent = Some(true);
                vec![obs]
            }
            Err(_) => vec![],
        }
    }

    async fn diagnose(&self, entity: &Entity, _ctx: &ScanContext) -> DiagnosticReport {
        DiagnosticReport {
            module: self.name().to_string(),
            entity_id: entity.id.clone(),
            target_url: entity
                .value
                .starts_with("http")
                .then(|| entity.value.clone()),
            verdict: Verdict::Skipped,
            matched_checks: vec![],
            failed_checks: vec![],
            http_status: None,
            elapsed_ms: 0.0,
            raw_excerpt: None,
            notes: "Fetches strictly through SafeHttpClient with MAX_AVATAR_BYTES cap.".to_string(),
        }
    }
}
