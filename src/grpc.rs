//! gRPC API (see proto/filegateway/v1/file_gateway.proto).

use std::time::Instant;

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

use crate::{
    engine::{Component, Outcome, ScanOutcome, ScanRequest, Shared},
    render::{self, Format, Refused, RenderRequest},
    scan::filetype::Kind,
    storage::clean_prefix,
};

pub mod pb {
    tonic::include_proto!("filegateway.v1");
    pub const FILE_DESCRIPTOR_SET: &[u8] =
        tonic::include_file_descriptor_set!("filegateway_descriptor");
}

use pb::{
    FileInfo, FileType, HealthRequest, HealthResponse, ImageFormat, OutputMode, ProcessEvent,
    ScanResult, UploadChunk, file_gateway_server::FileGateway, process_event::Event,
    upload_chunk::Part,
};

pub struct Service {
    pub gw: Shared,
}

// ── conversions ────────────────────────────────────────────────────────

fn kind_from_pb(t: i32) -> Option<Kind> {
    match FileType::try_from(t).ok()? {
        FileType::Pdf => Some(Kind::Pdf),
        FileType::Png => Some(Kind::Png),
        FileType::Jpeg => Some(Kind::Jpeg),
        FileType::Tiff => Some(Kind::Tiff),
        FileType::Webp => Some(Kind::Webp),
        FileType::Xlsx => Some(Kind::Xlsx),
        FileType::Xls => Some(Kind::Xls),
        FileType::Docx => Some(Kind::Docx),
        FileType::Gif => Some(Kind::Gif),
        FileType::Mp3 => Some(Kind::Mp3),
        FileType::Wav => Some(Kind::Wav),
        FileType::Ogg => Some(Kind::Ogg),
        FileType::Webm => Some(Kind::Webm),
        FileType::M4a => Some(Kind::M4a),
        FileType::Mp4 => Some(Kind::Mp4),
        FileType::Mov => Some(Kind::Mov),
        FileType::Aac => Some(Kind::Aac),
        FileType::Unspecified => None,
    }
}

fn kind_to_pb(k: Option<Kind>) -> i32 {
    (match k {
        Some(Kind::Pdf) => FileType::Pdf,
        Some(Kind::Png) => FileType::Png,
        Some(Kind::Jpeg) => FileType::Jpeg,
        Some(Kind::Tiff) => FileType::Tiff,
        Some(Kind::Webp) => FileType::Webp,
        Some(Kind::Xlsx) => FileType::Xlsx,
        Some(Kind::Xls) => FileType::Xls,
        Some(Kind::Docx) => FileType::Docx,
        Some(Kind::Gif) => FileType::Gif,
        Some(Kind::Mp3) => FileType::Mp3,
        Some(Kind::Wav) => FileType::Wav,
        Some(Kind::Ogg) => FileType::Ogg,
        Some(Kind::Webm) => FileType::Webm,
        Some(Kind::M4a) => FileType::M4a,
        Some(Kind::Mp4) => FileType::Mp4,
        Some(Kind::Mov) => FileType::Mov,
        Some(Kind::Aac) => FileType::Aac,
        None => FileType::Unspecified,
    }) as i32
}

fn outcome_to_pb(s: &ScanOutcome) -> ScanResult {
    ScanResult {
        outcome: (match s.outcome {
            Outcome::Clean => pb::Outcome::Clean,
            Outcome::Blocked => pb::Outcome::Blocked,
            Outcome::ScanFailed => pb::Outcome::ScanFailed,
            Outcome::Rejected => pb::Outcome::Rejected,
        }) as i32,
        sha256: s.sha256.clone(),
        detected_type: kind_to_pb(s.detected_type),
        detected_mime: s
            .detected_type
            .map(|k| k.mime().to_string())
            .unwrap_or_default(),
        size_bytes: s.size_bytes,
        findings: s
            .findings
            .iter()
            .map(|f| pb::Finding {
                scanner: f.scanner.clone(),
                name: f.name.clone(),
                description: f.description.clone(),
            })
            .collect(),
        message: s.message.clone(),
        error: s.error.clone(),
        clamav_ran: s.clamav_ran,
        yara_ran: s.yara_ran,
        duration_ms: s.duration_ms,
    }
}

fn component(c: &Component) -> pb::ComponentHealth {
    pb::ComponentHealth {
        enabled: c.enabled,
        up: c.up,
        info: c.info.clone(),
        error: c.error.clone(),
    }
}

fn scan_request(info: &FileInfo) -> ScanRequest {
    let policy = info.policy.unwrap_or_default();
    ScanRequest {
        filename: info.filename.chars().take(255).collect(),
        declared_size: Some(info.size_bytes).filter(|&s| s > 0),
        allowed: info
            .allowed_types
            .iter()
            .filter_map(|&t| kind_from_pb(t))
            .collect(),
        clamav: policy.clamav,
        yara: policy.yara,
        max_file_mb: policy.max_file_mb,
        labels: info
            .labels
            .iter()
            .take(16)
            .map(|(k, v)| (k.chars().take(64).collect(), v.chars().take(256).collect()))
            .collect(),
    }
}

/// Reads the upload: FileInfo first, then data. Stops reading as soon as the
/// file is over the limit (the scan then rejects it as too large).
async fn receive(
    mut stream: Streaming<UploadChunk>,
    hard_limit: u64,
) -> Result<(FileInfo, Vec<u8>, bool), Status> {
    let first = stream
        .message()
        .await?
        .ok_or_else(|| Status::invalid_argument("empty upload stream"))?;
    let Some(Part::Info(info)) = first.part else {
        return Err(Status::invalid_argument(
            "the first message must be FileInfo",
        ));
    };
    let mut data = Vec::with_capacity(info.size_bytes.min(hard_limit) as usize);
    let mut over = false;
    while let Some(chunk) = stream.message().await? {
        match chunk.part {
            Some(Part::Data(d)) => {
                if data.len() as u64 + d.len() as u64 > hard_limit {
                    over = true;
                    break;
                }
                data.extend_from_slice(&d);
            }
            Some(Part::Info(_)) => {
                return Err(Status::invalid_argument("FileInfo may only be sent once"));
            }
            None => {}
        }
    }
    Ok((info, data, over))
}

fn too_large(gw: &Shared, req: &ScanRequest, received: usize) -> ScanOutcome {
    ScanOutcome {
        outcome: Outcome::Rejected,
        sha256: String::new(),
        detected_type: None,
        size_bytes: received as u64,
        findings: vec![],
        message: format!(
            "{:?} is larger than the {} MB limit.",
            if req.filename.is_empty() {
                "file"
            } else {
                &req.filename
            },
            gw.cfg.max_file_mb
        ),
        error: String::new(),
        clamav_ran: false,
        yara_ran: false,
        duration_ms: 0,
    }
}

// ── service ────────────────────────────────────────────────────────────

#[tonic::async_trait]
impl FileGateway for Service {
    async fn scan_file(
        &self,
        request: Request<Streaming<UploadChunk>>,
    ) -> Result<Response<ScanResult>, Status> {
        let (info, data, over) =
            receive(request.into_inner(), self.gw.cfg.max_file_bytes()).await?;
        let req = scan_request(&info);
        let result = if over {
            too_large(&self.gw, &req, data.len())
        } else {
            self.gw.scan(&req, &data).await
        };
        Ok(Response::new(outcome_to_pb(&result)))
    }

    type ProcessDocumentStream = ReceiverStream<Result<ProcessEvent, Status>>;

    async fn process_document(
        &self,
        request: Request<Streaming<UploadChunk>>,
    ) -> Result<Response<Self::ProcessDocumentStream>, Status> {
        let started = Instant::now();
        let (info, data, over) =
            receive(request.into_inner(), self.gw.cfg.max_file_bytes()).await?;
        let gw = self.gw.clone();

        // Validate the output request before doing any work.
        let output = info.output.clone().unwrap_or_default();
        let mode = match OutputMode::try_from(output.mode).unwrap_or(OutputMode::Unspecified) {
            OutputMode::Unspecified => {
                if gw.storage.is_some() {
                    OutputMode::Store
                } else {
                    OutputMode::Inline
                }
            }
            m => m,
        };
        let prefix = if mode == OutputMode::Store {
            if gw.storage.is_none() {
                return Err(Status::failed_precondition(
                    "STORE output requested but this gateway has no object storage configured",
                ));
            }
            Some(
                clean_prefix(&output.object_prefix)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?,
            )
        } else {
            None
        };
        let ro = info.render.unwrap_or_default();
        let render_req = RenderRequest {
            dpi: if ro.dpi == 0 {
                gw.cfg.default_dpi
            } else {
                ro.dpi.clamp(36, gw.cfg.max_dpi)
            },
            format: if ImageFormat::try_from(ro.format) == Ok(ImageFormat::Jpeg) {
                Format::Jpeg
            } else {
                Format::Png
            },
            max_pages: if ro.max_pages == 0 {
                gw.cfg.max_pages
            } else {
                ro.max_pages.min(gw.cfg.max_pages)
            },
            jpeg_quality: if ro.jpeg_quality == 0 {
                90
            } else {
                ro.jpeg_quality.clamp(1, 100)
            },
        };

        let (tx, rx) = mpsc::channel(8);
        tokio::spawn(async move {
            let send = |e: Event| {
                let tx = tx.clone();
                async move { tx.send(Ok(ProcessEvent { event: Some(e) })).await.is_ok() }
            };
            let progress = |stage: &str, current: u32, total: u32| {
                Event::Progress(pb::Progress {
                    stage: stage.into(),
                    current,
                    total,
                })
            };

            let req = scan_request(&info);
            if !send(progress("scanning", 0, 1)).await {
                return;
            }
            let scan = if over {
                too_large(&gw, &req, data.len())
            } else {
                gw.scan(&req, &data).await
            };
            let clean = scan.outcome == Outcome::Clean;
            let kind = scan.detected_type;
            if !send(Event::Scan(outcome_to_pb(&scan))).await || !clean {
                return; // not clean: the verdict is the last event; nothing rendered or stored
            }
            let Some(kind) = kind else { return };

            if !send(progress("rendering", 0, 1)).await {
                return;
            }

            // INLINE: stream each page to the caller as soon as it (and every
            // page before it) is rendered, while later pages still render.
            if prefix.is_none() {
                let (ptx, mut prx) = mpsc::channel::<render::PageImage>(4);
                let forward = async {
                    while let Some(p) = prx.recv().await {
                        let fmt = match p.format {
                            Format::Png => ImageFormat::Png,
                            Format::Jpeg => ImageFormat::Jpeg,
                        };
                        let page = pb::Page {
                            number: p.number,
                            width: p.width,
                            height: p.height,
                            format: fmt as i32,
                            sha256: p.sha256,
                            size_bytes: p.data.len() as u64,
                            object_key: String::new(),
                            data: p.data,
                        };
                        if !send(Event::Page(page)).await {
                            return false; // caller gone; dropping prx stops rendering
                        }
                    }
                    true
                };
                let (res, delivered) = tokio::join!(
                    render::render_into(&gw.cfg, kind, &data, &render_req, ptx),
                    forward
                );
                match res {
                    Ok(total) if delivered => {
                        send(Event::Done(pb::Done {
                            page_count: total,
                            original_object_key: String::new(),
                            duration_ms: started.elapsed().as_millis() as u64,
                        }))
                        .await;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        let status = match e.downcast_ref::<Refused>() {
                            Some(r) => Status::invalid_argument(r.0.clone()),
                            None => {
                                tracing::error!(error = %e, file = %req.filename, "render failed");
                                Status::internal("rendering failed")
                            }
                        };
                        let _ = tx.send(Err(status)).await;
                    }
                }
                return;
            }

            let pages = match render::render(&gw.cfg, kind, &data, &render_req).await {
                Ok(p) => p,
                Err(e) => {
                    let status = match e.downcast_ref::<Refused>() {
                        Some(r) => Status::invalid_argument(r.0.clone()),
                        None => {
                            tracing::error!(error = %e, file = %req.filename, "render failed");
                            Status::internal("rendering failed")
                        }
                    };
                    let _ = tx.send(Err(status)).await;
                    return;
                }
            };

            let total = pages.len() as u32;
            let mut original_key = String::new();
            if let (Some(store), Some(prefix)) = (&gw.storage, &prefix)
                && output.store_original
            {
                let ext = kind.ext();
                match store
                    .put(&format!("{prefix}/original.{ext}"), data.clone())
                    .await
                {
                    Ok(k) => original_key = k,
                    Err(e) => {
                        tracing::error!(error = %e, "store original failed");
                        let _ = tx
                            .send(Err(Status::unavailable("storing the original failed")))
                            .await;
                        return;
                    }
                }
            }
            for (i, p) in pages.into_iter().enumerate() {
                let (fmt, ext) = match p.format {
                    Format::Png => (ImageFormat::Png, "png"),
                    Format::Jpeg => (ImageFormat::Jpeg, "jpg"),
                };
                let mut page = pb::Page {
                    number: p.number,
                    width: p.width,
                    height: p.height,
                    format: fmt as i32,
                    sha256: p.sha256,
                    size_bytes: p.data.len() as u64,
                    object_key: String::new(),
                    data: vec![],
                };
                match (&gw.storage, &prefix) {
                    (Some(store), Some(prefix)) => {
                        if !send(progress("storing", i as u32 + 1, total)).await {
                            return;
                        }
                        match store
                            .put(&format!("{prefix}/page-{:04}.{ext}", p.number), p.data)
                            .await
                        {
                            Ok(k) => page.object_key = k,
                            Err(e) => {
                                tracing::error!(error = %e, "store page failed");
                                let _ = tx
                                    .send(Err(Status::unavailable("storing a page failed")))
                                    .await;
                                return;
                            }
                        }
                    }
                    _ => page.data = p.data,
                }
                if !send(Event::Page(page)).await {
                    return;
                }
            }
            send(Event::Done(pb::Done {
                page_count: total,
                original_object_key: original_key,
                duration_ms: started.elapsed().as_millis() as u64,
            }))
            .await;
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn health(
        &self,
        _req: Request<HealthRequest>,
    ) -> Result<Response<HealthResponse>, Status> {
        let h = self.gw.health().await;
        let cfg = &self.gw.cfg;
        Ok(Response::new(HealthResponse {
            ready: h.ready,
            clamav: Some(component(&h.clamav)),
            yara: Some(component(&h.yara)),
            storage: Some(component(&h.storage)),
            renderer: Some(component(&h.renderer)),
            version: h.version.to_string(),
            defaults: Some(pb::ScanDefaults {
                clamav: cfg.clamav_enabled,
                yara: cfg.yara_enabled,
                max_file_mb: cfg.max_file_mb,
                max_pages: cfg.max_pages,
                client_may_disable: cfg.allow_client_disable,
            }),
        }))
    }
}

/// Optional shared-secret check: "authorization: Bearer <GATEWAY_API_TOKEN>".
pub fn auth_interceptor(token: Option<String>) -> impl tonic::service::Interceptor + Clone {
    move |req: Request<()>| -> Result<Request<()>, Status> {
        let Some(expected) = &token else {
            return Ok(req);
        };
        let got = req
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if crate::constant_time_eq(got.as_bytes(), format!("Bearer {expected}").as_bytes()) {
            Ok(req)
        } else {
            Err(Status::unauthenticated("missing or wrong API token"))
        }
    }
}
