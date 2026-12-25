use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

use async_trait::async_trait;
use once_cell::sync::Lazy;
use prism_core::{
    is_safe_relative_path, sanitize_display_url, DiagnosticReport, Entity, EntityType,
    ModuleContract, Observation, PrismError, Result, ScanContext, Verdict, MAX_AVATAR_BYTES,
    MAX_DOC_BYTES, MAX_ZIP_COMPRESSION_RATIO, MAX_ZIP_ENTRIES, MAX_ZIP_ENTRY_BYTES,
    MAX_ZIP_TOTAL_BYTES,
};
use quick_xml::events::Event;
use quick_xml::Reader;
use regex::Regex;
use serde_json::Value;
use zip::ZipArchive;

use crate::avatar_hash::{compute_dhash, detect_image_magic};

static EMAIL_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}").unwrap());
static URL_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r#"https?://[^\s"'<>)\]]+"#).unwrap());
static PDF_FIELD_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"/(Author|Creator|Producer|Title|Subject)\s*\(([^)]{1,240})\)").unwrap()
});

pub struct ExtractedDocSignals {
    pub creator_tool: Option<String>,
    pub authors: BTreeSet<String>,
    pub emails: Vec<(String, String)>, // (email, source_location)
    pub urls: Vec<(String, String)>,   // (url, source_location)
    pub avatar_hashes: Vec<(String, String)>, // (dhash, source_location)
    pub metadata_notes: Vec<(String, String)>, // (note, source_location)
}

fn read_zip_entry_bounded(
    archive: &mut ZipArchive<std::fs::File>,
    idx: usize,
    total_read: &mut u64,
) -> Result<(String, Vec<u8>)> {
    let entry = archive
        .by_index(idx)
        .map_err(|e| PrismError::ZipLimit(format!("corrupt zip entry: {e}")))?;
    let name = entry.name().to_string();
    if !is_safe_relative_path(&name) {
        return Err(PrismError::ZipLimit(format!(
            "unsafe zip entry path rejected: '{name}'"
        )));
    }
    let declared = entry.size();
    let compressed = entry.compressed_size().max(1);
    if declared > MAX_ZIP_ENTRY_BYTES {
        return Err(PrismError::ZipLimit(format!(
            "entry '{name}' exceeds {MAX_ZIP_ENTRY_BYTES} bytes ({declared})"
        )));
    }
    if declared > compressed.saturating_mul(MAX_ZIP_COMPRESSION_RATIO) && declared > 64 * 1024 {
        return Err(PrismError::ZipLimit(format!(
            "entry '{name}' exceeds max compression ratio ({MAX_ZIP_COMPRESSION_RATIO}:1)"
        )));
    }
    let mut limited = entry.take(MAX_ZIP_ENTRY_BYTES + 1);
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_ZIP_ENTRY_BYTES {
        return Err(PrismError::ZipLimit(format!(
            "entry '{name}' decompressed beyond {MAX_ZIP_ENTRY_BYTES} bytes"
        )));
    }
    *total_read = total_read.saturating_add(buf.len() as u64);
    if *total_read > MAX_ZIP_TOTAL_BYTES {
        return Err(PrismError::ZipLimit(format!(
            "archive exceeded total decompressed cap ({MAX_ZIP_TOTAL_BYTES} bytes)"
        )));
    }
    Ok((name, buf))
}

fn extract_xml_text_and_tags(bytes: &[u8]) -> (String, Vec<(String, String)>) {
    let mut reader = Reader::from_reader(bytes);
    reader.config_mut().trim_text(true);
    let mut text_parts = Vec::new();
    let mut tag_values = Vec::new();
    let mut current_tag = String::new();
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                current_tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                for attr in e.attributes().flatten() {
                    let key = String::from_utf8_lossy(attr.key.as_ref()).to_string();
                    if key.eq_ignore_ascii_case("Target") {
                        let val = String::from_utf8_lossy(&attr.value).to_string();
                        tag_values.push(("Target".to_string(), val));
                    }
                }
            }
            Ok(Event::Empty(e)) => {
                for attr in e.attributes().flatten() {
                    let key = String::from_utf8_lossy(attr.key.as_ref()).to_string();
                    if key.eq_ignore_ascii_case("Target") {
                        let val = String::from_utf8_lossy(&attr.value).to_string();
                        tag_values.push(("Target".to_string(), val));
                    }
                }
            }
            Ok(Event::Text(t)) => {
                if let Ok(s) = t.unescape() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        text_parts.push(trimmed.to_string());
                        if !current_tag.is_empty() {
                            tag_values.push((current_tag.clone(), trimmed.to_string()));
                        }
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    (text_parts.join(" "), tag_values)
}

pub fn parse_ooxml_file(path: &Path) -> Result<ExtractedDocSignals> {
    let file = std::fs::File::open(path)?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| PrismError::InvalidInput(format!("invalid OOXML archive: {e}")))?;
    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(PrismError::ZipLimit(format!(
            "archive has {} entries (max {MAX_ZIP_ENTRIES})",
            archive.len()
        )));
    }

    let mut signals = ExtractedDocSignals {
        creator_tool: None,
        authors: BTreeSet::new(),
        emails: Vec::new(),
        urls: Vec::new(),
        avatar_hashes: Vec::new(),
        metadata_notes: Vec::new(),
    };
    let mut total_read = 0u64;

    for idx in 0..archive.len() {
        let (name, bytes) = read_zip_entry_bounded(&mut archive, idx, &mut total_read)?;
        let lower = name.to_ascii_lowercase();

        // Embedded media images -> compute perceptual dHash
        if (lower.starts_with("ppt/media/") || lower.starts_with("word/media/"))
            && bytes.len() <= MAX_AVATAR_BYTES
            && detect_image_magic(&bytes).is_some()
        {
            if let Ok(hash) = compute_dhash(&bytes) {
                signals.avatar_hashes.push((hash, name.clone()));
            }
            continue;
        }

        if !lower.ends_with(".xml") && !lower.ends_with(".rels") {
            continue;
        }

        let (text, tags) = extract_xml_text_and_tags(&bytes);
        let location = if lower == "docprops/core.xml" {
            "core.xml".to_string()
        } else if lower == "docprops/app.xml" {
            "app.xml".to_string()
        } else if lower.contains("notesslide") {
            name.clone()
        } else if lower.ends_with(".rels") {
            format!("hyperlink:{name}")
        } else {
            name.clone()
        };

        for (tag, val) in tags {
            if lower == "docprops/core.xml"
                && (tag.ends_with("creator") || tag.ends_with("lastModifiedBy"))
                && !val.trim().is_empty()
            {
                signals.authors.insert(val.trim().to_string());
            }
            if lower == "docprops/app.xml" && tag == "Application" && !val.trim().is_empty() {
                signals.creator_tool = Some(val.trim().to_string());
            }
            if tag == "Target" && val.starts_with("http") {
                if let Some(clean) = sanitize_display_url(&val) {
                    signals.urls.push((clean, location.clone()));
                }
            }
            if tag == "Target" && val.to_ascii_lowercase().starts_with("mailto:") {
                let addr = val[7..]
                    .split('?')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if !addr.is_empty() {
                    signals.emails.push((addr, location.clone()));
                }
            }
        }

        for m in EMAIL_RE.find_iter(&text) {
            signals
                .emails
                .push((m.as_str().to_ascii_lowercase(), location.clone()));
        }
        for m in URL_RE.find_iter(&text) {
            if let Some(clean) = sanitize_display_url(m.as_str().trim_end_matches(['.', ',', ';']))
            {
                signals.urls.push((clean, location.clone()));
            }
        }
    }

    Ok(signals)
}

pub fn parse_pdf_file(path: &Path) -> Result<ExtractedDocSignals> {
    let bytes = std::fs::read(path)?;
    let lossy = String::from_utf8_lossy(&bytes);
    let mut signals = ExtractedDocSignals {
        creator_tool: None,
        authors: BTreeSet::new(),
        emails: Vec::new(),
        urls: Vec::new(),
        avatar_hashes: Vec::new(),
        metadata_notes: Vec::new(),
    };
    if lossy.contains("/Encrypt") {
        signals.metadata_notes.push((
            "PDF appears encrypted; skipping deep content extraction.".to_string(),
            "pdf-header".to_string(),
        ));
    }
    for cap in PDF_FIELD_RE.captures_iter(&lossy) {
        let key = &cap[1];
        let val = cap[2].trim();
        if val.is_empty() {
            continue;
        }
        if key == "Author" {
            signals.authors.insert(val.to_string());
        } else if key == "Creator" || key == "Producer" {
            signals.creator_tool = Some(val.to_string());
        }
        for m in EMAIL_RE.find_iter(val) {
            signals
                .emails
                .push((m.as_str().to_ascii_lowercase(), format!("pdf:{key}")));
        }
        for m in URL_RE.find_iter(val) {
            if let Some(clean) = sanitize_display_url(m.as_str()) {
                signals.urls.push((clean, format!("pdf:{key}")));
            }
        }
    }
    for m in EMAIL_RE.find_iter(&lossy) {
        signals
            .emails
            .push((m.as_str().to_ascii_lowercase(), "pdf:body".to_string()));
    }
    for m in URL_RE.find_iter(&lossy) {
        if let Some(clean) = sanitize_display_url(m.as_str().trim_end_matches(['.', ',', ')', '>']))
        {
            signals.urls.push((clean, "pdf:body".to_string()));
        }
    }
    Ok(signals)
}

pub struct DocumentMetadataModule;

#[async_trait]
impl ModuleContract for DocumentMetadataModule {
    fn name(&self) -> &'static str {
        "doc_metadata"
    }
    fn categories(&self) -> &'static [&'static str] {
        &["documents", "metadata", "offline"]
    }
    fn input_types(&self) -> &'static [EntityType] {
        &[EntityType::Document]
    }
    fn output_types(&self) -> &'static [EntityType] {
        &[
            EntityType::Email,
            EntityType::FullName,
            EntityType::Url,
            EntityType::AvatarHash,
            EntityType::MetadataLeak,
        ]
    }
    fn description(&self) -> &'static str {
        "Deep local extractor for PDF, PPTX, DOCX (with strict ZIP-bomb caps), and image metadata."
    }

    async fn run(&self, entity: &Entity, ctx: &ScanContext) -> Vec<Observation> {
        let path = Path::new(&entity.value);
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(_) => {
                return vec![Observation::new(
                    ctx.scan_id(),
                    self.name(),
                    &entity.id,
                    EntityType::MetadataLeak,
                    &entity.value,
                    Verdict::NotFound,
                    0.0,
                    "Supplied local document does not exist or is unreadable.",
                )];
            }
        };
        if !meta.is_file() || meta.len() > MAX_DOC_BYTES {
            return vec![Observation::new(
                ctx.scan_id(),
                self.name(),
                &entity.id,
                EntityType::MetadataLeak,
                &entity.value,
                Verdict::Skipped,
                0.0,
                format!("Document skipped (not a regular file or exceeds {MAX_DOC_BYTES} bytes)."),
            )];
        }

        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        let signals = match ext.as_str() {
            "pptx" | "docx" => match parse_ooxml_file(path) {
                Ok(s) => s,
                Err(err) => {
                    return vec![Observation::new(
                        ctx.scan_id(),
                        self.name(),
                        &entity.id,
                        EntityType::MetadataLeak,
                        &entity.value,
                        Verdict::Error,
                        0.0,
                        format!("OOXML parse rejected: {err}"),
                    )];
                }
            },
            "pdf" => match parse_pdf_file(path) {
                Ok(s) => s,
                Err(err) => {
                    return vec![Observation::new(
                        ctx.scan_id(),
                        self.name(),
                        &entity.id,
                        EntityType::MetadataLeak,
                        &entity.value,
                        Verdict::Error,
                        0.0,
                        format!("PDF parse failed: {err}"),
                    )];
                }
            },
            "png" | "jpg" | "jpeg" | "webp" | "gif" => {
                let bytes = match std::fs::read(path) {
                    Ok(b) => b,
                    Err(e) => {
                        return vec![Observation::new(
                            ctx.scan_id(),
                            self.name(),
                            &entity.id,
                            EntityType::MetadataLeak,
                            &entity.value,
                            Verdict::Error,
                            0.0,
                            format!("Image read failed: {e}"),
                        )];
                    }
                };
                if bytes.len() > MAX_AVATAR_BYTES || detect_image_magic(&bytes).is_none() {
                    return vec![Observation::new(
                        ctx.scan_id(),
                        self.name(),
                        &entity.id,
                        EntityType::MetadataLeak,
                        &entity.value,
                        Verdict::Skipped,
                        0.0,
                        "Unsupported or oversized image file.",
                    )];
                }
                let mut sig = ExtractedDocSignals {
                    creator_tool: None,
                    authors: BTreeSet::new(),
                    emails: Vec::new(),
                    urls: Vec::new(),
                    avatar_hashes: Vec::new(),
                    metadata_notes: Vec::new(),
                };
                if let Ok(hash) = compute_dhash(&bytes) {
                    sig.avatar_hashes.push((hash, "image:dhash".to_string()));
                }
                sig
            }
            _ => {
                return vec![Observation::new(
                    ctx.scan_id(),
                    self.name(),
                    &entity.id,
                    EntityType::MetadataLeak,
                    &entity.value,
                    Verdict::Skipped,
                    0.0,
                    format!("Unsupported document extension '.{ext}'."),
                )];
            }
        };

        let mut out = Vec::new();
        let attach_creator = |obs: &mut Observation| {
            if let Some(tool) = &signals.creator_tool {
                obs.evidence
                    .metadata
                    .insert("creator_tool".to_string(), Value::String(tool.clone()));
            }
        };

        let display_name = prism_core::sanitize_display_path(&entity.value);
        for author in &signals.authors {
            let mut obs = Observation::new(
                ctx.scan_id(),
                self.name(),
                &entity.id,
                EntityType::FullName,
                author,
                Verdict::Candidate,
                0.85,
                format!("Author metadata extracted from '{display_name}'."),
            );
            obs.evidence.matched_marker = Some("doc-author".to_string());
            obs.evidence.negative_marker_absent = Some(true);
            obs.evidence.source_location = Some("core.xml/pdf-meta".to_string());
            attach_creator(&mut obs);
            out.push(obs);
        }

        let mut seen_emails = BTreeSet::new();
        for (email, loc) in &signals.emails {
            if !seen_emails.insert(email.clone()) {
                continue;
            }
            let mut obs = Observation::new(
                ctx.scan_id(),
                self.name(),
                &entity.id,
                EntityType::Email,
                email,
                Verdict::Candidate,
                0.88,
                format!("Embedded email extracted from {loc}."),
            );
            obs.evidence.matched_marker = Some("doc-email".to_string());
            obs.evidence.negative_marker_absent = Some(true);
            obs.evidence.source_location = Some(loc.clone());
            attach_creator(&mut obs);
            out.push(obs);
        }

        let mut seen_urls = BTreeSet::new();
        for (url, loc) in &signals.urls {
            if !seen_urls.insert(url.clone()) {
                continue;
            }
            let mut obs = Observation::new(
                ctx.scan_id(),
                self.name(),
                &entity.id,
                EntityType::Url,
                url,
                Verdict::Candidate,
                0.80,
                format!("Embedded URL extracted from {loc}."),
            );
            obs.url = Some(url.clone());
            obs.evidence.matched_marker = Some("doc-url".to_string());
            obs.evidence.negative_marker_absent = Some(true);
            obs.evidence.source_location = Some(loc.clone());
            attach_creator(&mut obs);
            out.push(obs);
        }

        for (hash, loc) in &signals.avatar_hashes {
            let mut obs = Observation::new(
                ctx.scan_id(),
                self.name(),
                &entity.id,
                EntityType::AvatarHash,
                hash,
                Verdict::Candidate,
                0.90,
                format!("Perceptual dHash computed from {loc}."),
            );
            obs.evidence.matched_marker = Some("dhash-computed".to_string());
            obs.evidence.negative_marker_absent = Some(true);
            obs.evidence.source_location = Some(loc.clone());
            attach_creator(&mut obs);
            out.push(obs);
        }

        for (note, loc) in &signals.metadata_notes {
            let mut obs = Observation::new(
                ctx.scan_id(),
                self.name(),
                &entity.id,
                EntityType::MetadataLeak,
                note,
                Verdict::Skipped,
                0.0,
                format!("Note ({loc}): {note}"),
            );
            obs.evidence.source_location = Some(loc.clone());
            out.push(obs);
        }

        out
    }

    async fn diagnose(&self, entity: &Entity, _ctx: &ScanContext) -> DiagnosticReport {
        let exists = Path::new(&entity.value).is_file();
        DiagnosticReport {
            module: self.name().to_string(),
            entity_id: entity.id.clone(),
            target_url: None,
            verdict: if exists {
                Verdict::Candidate
            } else {
                Verdict::NotFound
            },
            matched_checks: if exists {
                vec!["local file accessible".to_string()]
            } else {
                vec![]
            },
            failed_checks: if exists {
                vec![]
            } else {
                vec!["file missing".to_string()]
            },
            http_status: None,
            elapsed_ms: 0.1,
            raw_excerpt: None,
            notes:
                "Enforces strict ZIP-bomb caps (512 entries, 10MB/entry, 50MB total, 100:1 ratio)."
                    .to_string(),
        }
    }
}
