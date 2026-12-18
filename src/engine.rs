//! The scan pipeline shared by the gRPC and HTTP APIs.
//!
//! Order: size -> real file type -> ClamAV -> PDF structure check -> YARA-X
//! (on the file, and on the decompressed PDF). Rules:
//!   - anything flagged                          -> BLOCKED
//!   - a scanner that is on but cannot scan      -> SCAN_FAILED (never "clean")
//!   - wrong type / too large / bad request      -> REJECTED
//!   - a scanner that is off                     -> skipped
//!
//! The PDF structure check belongs to the YARA switch.
//!
//! ClamAV runs at the same time as the structure check and YARA-X; the
//! results are then applied in the order above, so the verdict is the same
//! as running them one after another.
//!
//! A CLEAN verdict is remembered for `verdict_cache_ttl`, keyed by the file's
//! sha256, the scanners that ran and the YARA rule-set hash, so the same bytes
//! scanned again (at upload, then in ProcessDocument) skip the scanners.
//! Only CLEAN is cached; editing the rules changes the key.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Instant,
};

use sha2::{Digest, Sha256};

use crate::{
    config::Config,
    scan::{clamav, filetype::Kind, pdf, yara::YaraEngine},
    storage::Storage,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Clean,
    Blocked,
    ScanFailed,
    Rejected,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct Finding {
    pub scanner: String,
    pub name: String,
    pub description: String,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct ScanOutcome {
    pub outcome: Outcome,
    pub sha256: String,
    #[serde(serialize_with = "ser_kind")]
    pub detected_type: Option<Kind>,
    pub size_bytes: u64,
    pub findings: Vec<Finding>,
    pub message: String,
    pub error: String,
    pub clamav_ran: bool,
    pub yara_ran: bool,
    pub duration_ms: u64,
}

fn ser_kind<S: serde::Serializer>(k: &Option<Kind>, s: S) -> Result<S::Ok, S::Error> {
    match k {
        Some(k) => s.serialize_str(k.name()),
        None => s.serialize_none(),
    }
}

/// What the caller asked for (from gRPC FileInfo or HTTP query).
#[derive(Clone, Debug, Default)]
pub struct ScanRequest {
    pub filename: String,
    pub declared_size: Option<u64>,
    pub allowed: Vec<Kind>,
    pub clamav: Option<bool>,
    pub yara: Option<bool>,
    pub max_file_mb: Option<u32>,
    pub labels: HashMap<String, String>,
}

pub struct Gateway {
    pub cfg: Config,
    pub yara: Arc<YaraEngine>,
    pub storage: Option<Storage>,
    pub verdicts: VerdictCache,
}

/// Recent CLEAN verdicts: key -> when it was scanned.
#[derive(Default)]
pub struct VerdictCache(Mutex<HashMap<String, Instant>>);

const VERDICT_CACHE_MAX: usize = 4096;

impl VerdictCache {
    fn key(sha: &str, clamav: bool, yara: bool, rules: &str) -> String {
        format!("{sha}|c{}|y{}|{rules}", clamav as u8, yara as u8)
    }

    fn hit(&self, key: &str, ttl: std::time::Duration) -> bool {
        let map = self.0.lock().unwrap();
        map.get(key).is_some_and(|t| t.elapsed() < ttl)
    }

    fn insert(&self, key: String, ttl: std::time::Duration) {
        let mut map = self.0.lock().unwrap();
        if map.len() >= VERDICT_CACHE_MAX {
            map.retain(|_, t| t.elapsed() < ttl);
            if map.len() >= VERDICT_CACHE_MAX {
                map.clear();
            }
        }
        map.insert(key, Instant::now());
    }
}

pub type Shared = Arc<Gateway>;

/// The scanners and limit that apply to one request.
pub struct Effective {
    pub clamav: bool,
    pub yara: bool,
    pub max_bytes: u64,
}

impl Gateway {
    /// Applies the request's policy on top of the gateway defaults.
    pub fn effective(&self, req: &ScanRequest) -> Result<Effective, String> {
        let cfg = &self.cfg;
        let mut clam = cfg.clamav_enabled;
        let mut yara = cfg.yara_enabled;
        if let Some(want) = req.clamav {
            if !want && cfg.clamav_enabled && !cfg.allow_client_disable {
                return Err("This gateway does not allow callers to switch ClamAV off.".into());
            }
            clam = want;
        }
        if let Some(want) = req.yara {
            if !want && cfg.yara_enabled && !cfg.allow_client_disable {
                return Err("This gateway does not allow callers to switch YARA off.".into());
            }
            yara = want;
        }
        let mut max_bytes = cfg.max_file_bytes();
        if let Some(mb) = req.max_file_mb.filter(|&m| m > 0) {
            max_bytes = max_bytes.min(mb as u64 * 1024 * 1024);
        }
        Ok(Effective {
            clamav: clam,
            yara,
            max_bytes,
        })
    }

    pub async fn scan(&self, req: &ScanRequest, data: &[u8]) -> ScanOutcome {
        let started = Instant::now();
        let mut out = ScanOutcome {
            outcome: Outcome::Clean,
            sha256: hex::encode(Sha256::digest(data)),
            detected_type: None,
            size_bytes: data.len() as u64,
            findings: vec![],
            message: String::new(),
            error: String::new(),
            clamav_ran: false,
            yara_ran: false,
            duration_ms: 0,
        };
        self.scan_into(req, data, &mut out).await;
        out.duration_ms = started.elapsed().as_millis() as u64;
        tracing::info!(
            file = %req.filename, sha256 = %out.sha256, size = out.size_bytes,
            outcome = ?out.outcome, findings = ?out.findings.iter().map(|f| &f.name).collect::<Vec<_>>(),
            error = %out.error, ms = out.duration_ms, labels = ?req.labels, "scan"
        );
        out
    }

    async fn scan_into(&self, req: &ScanRequest, data: &[u8], out: &mut ScanOutcome) {
        let name = if req.filename.is_empty() {
            "file".to_string()
        } else {
            req.filename.clone()
        };
        let reject = |out: &mut ScanOutcome, msg: String| {
            out.outcome = Outcome::Rejected;
            out.message = msg;
        };

        let eff = match self.effective(req) {
            Ok(e) => e,
            Err(msg) => return reject(out, msg),
        };
        if data.is_empty() {
            return reject(out, format!("{name:?} is empty."));
        }
        if data.len() as u64 > eff.max_bytes {
            return reject(
                out,
                format!(
                    "{name:?} is larger than the {} MB limit.",
                    eff.max_bytes / 1024 / 1024
                ),
            );
        }
        if let Some(declared) = req.declared_size.filter(|&s| s > 0)
            && declared != data.len() as u64
        {
            return reject(
                out,
                format!(
                    "{name:?} arrived incomplete ({} of {declared} bytes).",
                    data.len()
                ),
            );
        }
        let allowed: &[Kind] = if req.allowed.is_empty() {
            &Kind::DEFAULT_ALLOWED
        } else {
            &req.allowed
        };
        out.detected_type = crate::scan::filetype::detect(data);
        match out.detected_type {
            Some(k) if allowed.contains(&k) => {}
            _ => {
                let names: Vec<_> = allowed.iter().map(|k| k.name()).collect();
                out.error = format!(
                    "detected type: {}",
                    out.detected_type.map_or("unknown", |k| k.name())
                );
                return reject(
                    out,
                    format!("{name:?} is not a valid {} file.", names.join(" / ")),
                );
            }
        }

        let blocked = |out: &mut ScanOutcome| {
            out.outcome = Outcome::Blocked;
            out.message = format!("Upload blocked: {name:?} failed the security scan.");
        };
        let failed = |out: &mut ScanOutcome, scanner: &str, err: String| {
            out.outcome = Outcome::ScanFailed;
            out.error = format!("{scanner}: {err}");
            out.message = format!(
                "Failed to scan file {name:?}, so it was not accepted. Please try again later."
            );
        };

        // Same bytes, same scanners, same rules, scanned clean a moment ago.
        let ttl = self.cfg.verdict_cache_ttl;
        let cache_key = (!ttl.is_zero() && (eff.clamav || eff.yara)).then(|| {
            let rules = if eff.yara { self.yara.status().hash } else { String::new() };
            VerdictCache::key(&out.sha256, eff.clamav, eff.yara, &rules)
        });
        if let Some(k) = &cache_key
            && self.verdicts.hit(k, ttl)
        {
            out.clamav_ran = eff.clamav;
            out.yara_ran = eff.yara;
            out.outcome = Outcome::Clean;
            out.message = format!("{name:?} passed the security scan.");
            tracing::debug!(file = %name, sha256 = %out.sha256, "verdict from cache");
            return;
        }

        // ClamAV and (structure check + YARA-X) run at the same time.
        let clam = async {
            if eff.clamav {
                Some(clamav::scan(&self.cfg.clamav_addr, data, self.cfg.scan_timeout).await)
            } else {
                None
            }
        };
        let yara = async {
            if eff.yara {
                Some(self.yara_and_structure(data, out.detected_type).await)
            } else {
                None
            }
        };
        let (clam, yara) = tokio::join!(clam, yara);

        // Applied in the documented order: ClamAV first, then YARA.
        if let Some(res) = clam {
            out.clamav_ran = true;
            match res {
                Ok(None) => {}
                Ok(Some(sig)) => {
                    out.findings.push(Finding {
                        scanner: "clamav".into(),
                        name: sig,
                        description: "Known malware signature".into(),
                    });
                    return blocked(out);
                }
                Err(e) => return failed(out, "clamav", e.to_string()),
            }
        }
        if let Some(res) = yara {
            out.yara_ran = true;
            match res {
                Ok(findings) => out.findings.extend(findings),
                Err((scanner, e)) => return failed(out, scanner, e),
            }
            if !out.findings.is_empty() {
                return blocked(out);
            }
        }
        out.outcome = Outcome::Clean;
        out.message = format!("{name:?} passed the security scan.");
        if let Some(k) = cache_key {
            self.verdicts.insert(k, ttl);
        }
    }

    /// The PDF structure check (PDFs only) and YARA-X on the file and on the
    /// decompressed PDF. Err carries the scanner name and the error.
    async fn yara_and_structure(
        &self,
        data: &[u8],
        kind: Option<Kind>,
    ) -> Result<Vec<Finding>, (&'static str, String)> {
        let mut findings = Vec::new();
        let mut targets: Vec<Vec<u8>> = Vec::new();
        if kind == Some(Kind::Pdf) {
            match pdf::check(data, &self.cfg.work_dir, self.cfg.pdf_check_timeout).await {
                Ok((found, expanded)) => {
                    for f in found {
                        findings.push(Finding {
                            scanner: "structure".into(),
                            name: f.rule,
                            description: f.description,
                        });
                    }
                    if let Some(e) = expanded {
                        targets.push(e);
                    }
                }
                Err(e) => return Err(("pdf structure check", e.to_string())),
            }
        }
        let yara = self.yara.clone();
        let limit = self.cfg.scan_timeout;
        let raw = data.to_vec();
        let ooxml = kind.is_some_and(Kind::is_ooxml);
        let result = tokio::task::spawn_blocking(move || {
            if ooxml {
                let rels = crate::scan::filetype::ooxml_relationships(&raw);
                if !rels.is_empty() {
                    targets.push(rels);
                }
            }
            let mut all = yara.scan(&raw, limit)?;
            for t in &targets {
                all.extend(yara.scan(t, limit)?);
            }
            anyhow::Ok(all)
        })
        .await
        .unwrap_or_else(|e| Err(anyhow::anyhow!("yara task: {e}")));
        match result {
            Ok(matches) => {
                for m in matches {
                    if !findings
                        .iter()
                        .any(|f| f.scanner == "yara" && f.name == m.rule)
                    {
                        findings.push(Finding {
                            scanner: "yara".into(),
                            name: m.rule,
                            description: m.description,
                        });
                    }
                }
                Ok(findings)
            }
            Err(e) => Err(("yara", e.to_string())),
        }
    }
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct Component {
    pub enabled: bool,
    pub up: bool,
    pub info: String,
    pub error: String,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct HealthReport {
    pub ready: bool,
    pub clamav: Component,
    pub yara: Component,
    pub storage: Component,
    pub renderer: Component,
    pub version: &'static str,
    pub defaults: serde_json::Value,
}

impl Gateway {
    pub async fn health(&self) -> HealthReport {
        let cfg = &self.cfg;
        let mut clam = Component {
            enabled: cfg.clamav_enabled,
            ..Default::default()
        };
        match clamav::ping(&cfg.clamav_addr).await {
            Ok(()) => {
                clam.up = true;
                clam.info = clamav::version(&cfg.clamav_addr).await.unwrap_or_default();
            }
            Err(e) => clam.error = e.to_string(),
        }
        let ys = self.yara.status();
        let yara = Component {
            enabled: cfg.yara_enabled,
            up: ys.ready,
            info: if ys.ready {
                format!("{} rules ({})", ys.rules, ys.hash)
            } else {
                String::new()
            },
            error: ys.error,
        };
        let mut storage = Component {
            enabled: self.storage.is_some(),
            ..Default::default()
        };
        if let Some(s) = &self.storage {
            match tokio::time::timeout(std::time::Duration::from_secs(5), s.ping()).await {
                Ok(Ok(())) => {
                    storage.up = true;
                    storage.info = format!("bucket {}", s.bucket);
                }
                Ok(Err(e)) => storage.error = format!("{e:#}"),
                Err(_) => storage.error = "timed out".into(),
            }
        }
        let mut renderer = Component {
            enabled: true,
            ..Default::default()
        };
        match tokio::process::Command::new(&cfg.pdftoppm)
            .arg("-v")
            .output()
            .await
        {
            Ok(o) => {
                renderer.up = true;
                renderer.info = String::from_utf8_lossy(&o.stderr)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
            }
            Err(e) => renderer.error = format!("{}: {e}", cfg.pdftoppm),
        }
        let ready = (!clam.enabled || clam.up) && (!yara.enabled || yara.up) && renderer.up;
        HealthReport {
            ready,
            clamav: clam,
            yara,
            storage,
            renderer,
            version: env!("CARGO_PKG_VERSION"),
            defaults: serde_json::json!({
                "clamav": cfg.clamav_enabled,
                "yara": cfg.yara_enabled,
                "max_file_mb": cfg.max_file_mb,
                "max_pages": cfg.max_pages,
                "client_may_disable": cfg.allow_client_disable,
            }),
        }
    }
}
