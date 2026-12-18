//! Settings, all from environment variables (see README for the full list).

use std::{env, net::SocketAddr, path::PathBuf, time::Duration};

#[derive(Clone, Debug)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
    pub prefix: String,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub grpc_addr: SocketAddr,
    pub http_addr: Option<SocketAddr>,
    pub api_token: Option<String>,

    pub clamav_enabled: bool,
    pub clamav_addr: String,
    pub yara_enabled: bool,
    pub yara_rules_dir: PathBuf,
    pub allow_client_disable: bool,

    pub max_file_mb: u32,
    pub max_pages: u32,
    pub max_page_pixels: u64,
    pub default_dpi: u32,
    pub max_dpi: u32,

    pub scan_timeout: Duration,
    pub pdf_check_timeout: Duration,
    pub render_timeout: Duration,
    /// Pages rendered at the same time (one pdftoppm per page).
    pub render_workers: usize,
    /// How long a CLEAN verdict is reused for the same bytes and policy
    /// (0 = never). Saves the second scan when a caller scans at upload
    /// and again in ProcessDocument.
    pub verdict_cache_ttl: Duration,
    /// PNG pages: "rust" = pdftoppm renders raw pixels and the gateway
    /// compresses them (same pixels and DPI, much faster, smaller files);
    /// "pdftoppm" = pdftoppm writes the PNG itself (byte-identical to
    /// `pdftoppm -png` output).
    pub png_encoder_rust: bool,

    pub pdftoppm: String,
    pub pdfinfo: String,
    pub work_dir: PathBuf,

    pub s3: Option<S3Config>,
}

fn var(key: &str, default: &str) -> String {
    env::var(key)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn flag(key: &str, default: bool) -> bool {
    match env::var(key).ok().map(|v| v.trim().to_ascii_lowercase()) {
        Some(v) if ["1", "true", "yes", "on"].contains(&v.as_str()) => true,
        Some(v) if ["0", "false", "no", "off"].contains(&v.as_str()) => false,
        _ => default,
    }
}

fn num<T: std::str::FromStr>(key: &str, default: T) -> T {
    env::var(key)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(default)
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let http = var("GATEWAY_HTTP_ADDR", "0.0.0.0:8080");
        let s3 = env::var("S3_ENDPOINT")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(|endpoint| S3Config {
                endpoint,
                bucket: var("S3_BUCKET", ""),
                access_key: var("S3_ACCESS_KEY", ""),
                secret_key: var("S3_SECRET_KEY", ""),
                region: var("S3_REGION", "us-east-1"),
                prefix: var("S3_PREFIX", "").trim_matches('/').to_string(),
            });
        if let Some(s) = &s3 {
            anyhow::ensure!(
                !s.bucket.is_empty(),
                "S3_ENDPOINT is set but S3_BUCKET is empty"
            );
        }
        let cfg = Config {
            grpc_addr: var("GATEWAY_GRPC_ADDR", "0.0.0.0:50051").parse()?,
            http_addr: if http == "off" {
                None
            } else {
                Some(http.parse()?)
            },
            api_token: env::var("GATEWAY_API_TOKEN")
                .ok()
                .filter(|t| !t.trim().is_empty()),

            clamav_enabled: flag("CLAMAV_ENABLED", true),
            clamav_addr: var("CLAMAV_ADDR", "127.0.0.1:3310"),
            yara_enabled: flag("YARA_ENABLED", true),
            yara_rules_dir: PathBuf::from(var("YARA_RULES_DIR", "./rules")),
            allow_client_disable: flag("GATEWAY_ALLOW_CLIENT_DISABLE", false),

            max_file_mb: num("MAX_FILE_MB", 100u32).max(1),
            max_pages: num("MAX_PAGES", 200u32).max(1),
            max_page_pixels: num("MAX_PAGE_PIXELS", 60_000_000u64),
            default_dpi: num("RENDER_DPI", 200u32).clamp(36, 600),
            max_dpi: num("MAX_RENDER_DPI", 400u32).clamp(36, 600),

            scan_timeout: Duration::from_secs(num("SCAN_TIMEOUT_SEC", 60u64).max(5)),
            pdf_check_timeout: Duration::from_secs(num("PDF_CHECK_TIMEOUT_SEC", 45u64).max(5)),
            render_timeout: Duration::from_secs(num("RENDER_TIMEOUT_SEC", 300u64).max(10)),
            render_workers: num(
                "RENDER_WORKERS",
                std::thread::available_parallelism().map_or(4, |n| n.get()).min(8),
            )
            .clamp(1, 64),
            verdict_cache_ttl: Duration::from_secs(num("VERDICT_CACHE_SEC", 300u64)),
            png_encoder_rust: !var("PNG_ENCODER", "rust").trim().eq_ignore_ascii_case("pdftoppm"),

            pdftoppm: var("PDFTOPPM_BIN", "pdftoppm"),
            pdfinfo: var("PDFINFO_BIN", "pdfinfo"),
            work_dir: PathBuf::from(var("WORK_DIR", &env::temp_dir().to_string_lossy())),

            s3,
        };
        Ok(cfg)
    }

    pub fn max_file_bytes(&self) -> u64 {
        self.max_file_mb as u64 * 1024 * 1024
    }
}
