//! Small HTTP/JSON API for callers that prefer plain HTTP (curl, FastAPI, ...):
//!   GET  /healthz              liveness (200 "ok")
//!   GET  /readyz               health report (200 ready / 503 not ready)
//!   POST /v1/scan              raw file in the body -> JSON verdict
//!        ?filename=x.pdf&types=pdf,png&clamav=false&yara=true&max_file_mb=20
//! Page rendering is gRPC only (ProcessDocument).

use std::collections::HashMap;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};

use crate::{
    engine::{Outcome, ScanRequest, Shared},
    scan::filetype::Kind,
};

pub fn router(gw: Shared) -> Router {
    let limit = gw.cfg.max_file_bytes() as usize + 64 * 1024;
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(readyz))
        .route("/v1/scan", post(scan).layer(DefaultBodyLimit::max(limit)))
        .with_state(gw)
}

fn authorized(gw: &Shared, headers: &HeaderMap) -> bool {
    let Some(expected) = &gw.cfg.api_token else {
        return true;
    };
    let got = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    crate::constant_time_eq(got.as_bytes(), format!("Bearer {expected}").as_bytes())
}

async fn readyz(State(gw): State<Shared>) -> Response {
    let h = gw.health().await;
    let code = if h.ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(h)).into_response()
}

fn parse_kind(s: &str) -> Option<Kind> {
    Some(match s.trim().to_ascii_lowercase().as_str() {
        "pdf" => Kind::Pdf,
        "png" => Kind::Png,
        "jpg" | "jpeg" => Kind::Jpeg,
        "tif" | "tiff" => Kind::Tiff,
        "webp" => Kind::Webp,
        "xlsx" => Kind::Xlsx,
        "xls" => Kind::Xls,
        "docx" => Kind::Docx,
        "gif" => Kind::Gif,
        "mp3" => Kind::Mp3,
        "wav" => Kind::Wav,
        "ogg" | "oga" | "opus" => Kind::Ogg,
        "webm" => Kind::Webm,
        "m4a" => Kind::M4a,
        "mp4" | "m4v" => Kind::Mp4,
        "mov" => Kind::Mov,
        "aac" => Kind::Aac,
        _ => return None,
    })
}

fn parse_bool(v: Option<&String>) -> Result<Option<bool>, String> {
    match v.map(|s| s.trim().to_ascii_lowercase()) {
        None => Ok(None),
        Some(s) if s == "true" || s == "1" => Ok(Some(true)),
        Some(s) if s == "false" || s == "0" => Ok(Some(false)),
        Some(s) => Err(format!("not a boolean: {s}")),
    }
}

async fn scan(
    State(gw): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    if !authorized(&gw, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "missing or wrong API token"})),
        )
            .into_response();
    }
    let bad = |msg: String| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": msg})),
        )
            .into_response()
    };
    let mut allowed = Vec::new();
    if let Some(types) = q.get("types") {
        for t in types.split(',').filter(|t| !t.trim().is_empty()) {
            match parse_kind(t) {
                Some(k) => allowed.push(k),
                None => return bad(format!("unknown file type {t:?}")),
            }
        }
    }
    let (clamav, yara) = match (parse_bool(q.get("clamav")), parse_bool(q.get("yara"))) {
        (Ok(c), Ok(y)) => (c, y),
        (Err(e), _) | (_, Err(e)) => return bad(e),
    };
    let req = ScanRequest {
        filename: q
            .get("filename")
            .map(|f| f.chars().take(255).collect())
            .unwrap_or_default(),
        declared_size: None,
        allowed,
        clamav,
        yara,
        max_file_mb: q.get("max_file_mb").and_then(|v| v.parse().ok()),
        labels: q
            .iter()
            .filter(|(k, _)| k.starts_with("label_"))
            .take(16)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    };
    let result = gw.scan(&req, &body).await;
    // 200 for every verdict; 503 only when a scanner could not run.
    let code = if result.outcome == Outcome::ScanFailed {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    let mut body = serde_json::to_value(&result).unwrap_or_default();
    if let Some(obj) = body.as_object_mut() {
        obj.insert(
            "detected_mime".into(),
            result.detected_type.map(|k| k.mime()).into(),
        );
    }
    (code, Json(body)).into_response()
}
