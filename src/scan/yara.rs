//! YARA-X rules from a folder, recompiled automatically when a rule file is
//! added, changed or removed. A folder whose rules do not compile leaves the
//! engine "not ready": scans then fail (and uploads are rejected) rather than
//! running with no rules.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use anyhow::{Context, anyhow};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug)]
pub struct Match {
    pub rule: String,
    pub description: String,
}

type Signature = Vec<(PathBuf, SystemTime, u64)>;

struct Loaded {
    rules: Arc<yara_x::Rules>,
    count: usize,
    hash: String,
}

struct State {
    sig: Option<Signature>,
    loaded: Option<Loaded>,
    error: String,
}

pub struct YaraEngine {
    dir: PathBuf,
    state: Mutex<State>,
}

pub struct YaraStatus {
    pub ready: bool,
    pub rules: usize,
    pub hash: String,
    pub error: String,
}

fn rule_files(dir: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let p = entry?.path();
        if p.is_dir() {
            out.extend(rule_files(&p)?);
        } else if matches!(p.extension().and_then(|e| e.to_str()), Some("yar" | "yara")) {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
}

fn signature(files: &[PathBuf]) -> Signature {
    files
        .iter()
        .map(|f| {
            let m = fs::metadata(f).ok();
            (
                f.clone(),
                m.as_ref()
                    .and_then(|m| m.modified().ok())
                    .unwrap_or(SystemTime::UNIX_EPOCH),
                m.map_or(0, |m| m.len()),
            )
        })
        .collect()
}

impl YaraEngine {
    pub fn new(dir: PathBuf) -> Self {
        let e = Self {
            dir,
            state: Mutex::new(State {
                sig: None,
                loaded: None,
                error: String::new(),
            }),
        };
        e.refresh();
        e
    }

    /// Recompile if the rule files changed. Returns the rules, or None if they do not compile.
    fn refresh(&self) -> Option<Arc<yara_x::Rules>> {
        let files = match rule_files(&self.dir) {
            Ok(f) => f,
            Err(e) => {
                let mut st = self.state.lock().unwrap();
                st.loaded = None;
                st.sig = None;
                st.error = e.to_string();
                return None;
            }
        };
        let sig = signature(&files);
        let mut st = self.state.lock().unwrap();
        if st.sig.as_ref() == Some(&sig) {
            return st.loaded.as_ref().map(|l| l.rules.clone());
        }
        match compile(&files) {
            Ok(loaded) => {
                tracing::info!(rules = loaded.count, hash = %loaded.hash, "yara rules loaded");
                st.error.clear();
                st.loaded = Some(loaded);
            }
            Err(e) => {
                tracing::error!(error = %e, "yara rules failed to compile");
                st.error = e.to_string();
                st.loaded = None;
            }
        }
        st.sig = Some(sig);
        st.loaded.as_ref().map(|l| l.rules.clone())
    }

    pub fn status(&self) -> YaraStatus {
        self.refresh();
        let st = self.state.lock().unwrap();
        match &st.loaded {
            Some(l) => YaraStatus {
                ready: l.count > 0,
                rules: l.count,
                hash: l.hash.clone(),
                error: String::new(),
            },
            None => YaraStatus {
                ready: false,
                rules: 0,
                hash: String::new(),
                error: st.error.clone(),
            },
        }
    }

    /// Scan one buffer. Blocking (CPU-bound): call from spawn_blocking.
    pub fn scan(&self, data: &[u8], limit: Duration) -> anyhow::Result<Vec<Match>> {
        let rules = self.refresh().ok_or_else(|| {
            let st = self.state.lock().unwrap();
            anyhow!(
                "no YARA rules loaded: {}",
                if st.error.is_empty() {
                    "empty rules folder"
                } else {
                    &st.error
                }
            )
        })?;
        let mut scanner = yara_x::Scanner::new(&rules);
        scanner.set_timeout(limit);
        let results = scanner.scan(data).map_err(|e| anyhow!("yara scan: {e}"))?;
        let mut out = Vec::new();
        for rule in results.matching_rules() {
            let mut description = String::new();
            for (key, value) in rule.metadata() {
                if key == "description"
                    && let yara_x::MetaValue::String(s) = value
                {
                    description = s.to_string();
                }
            }
            out.push(Match {
                rule: rule.identifier().to_string(),
                description,
            });
        }
        Ok(out)
    }
}

fn compile(files: &[PathBuf]) -> anyhow::Result<Loaded> {
    anyhow::ensure!(!files.is_empty(), "no .yar files found");
    let mut compiler = yara_x::Compiler::new();
    let mut hash = Sha256::new();
    for f in files {
        let src = fs::read_to_string(f).with_context(|| format!("read {}", f.display()))?;
        hash.update(src.as_bytes());
        compiler
            .add_source(
                yara_x::SourceCode::from(src.as_str()).with_origin(f.to_string_lossy().as_ref()),
            )
            .map_err(|e| anyhow!("{}: {e}", f.display()))?;
    }
    let rules = compiler.build();
    let count = rules.iter().count();
    Ok(Loaded {
        rules: Arc::new(rules),
        count,
        hash: hex::encode(&hash.finalize()[..8]),
    })
}
