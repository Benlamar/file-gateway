//! file-gateway: security scanning and page rendering for untrusted files.
//!
//!   file-gateway            run the gRPC (and HTTP) server
//!   file-gateway version    print the version
//!   file-gateway healthcheck   exit 0 if the running gateway is ready (Docker HEALTHCHECK)
//!   file-gateway pdf-check <in> <out>   internal: PDF structure check (child process)

mod config;
mod engine;
mod grpc;
mod http;
mod render;
mod scan;
mod storage;

use std::{sync::Arc, time::Duration};

use anyhow::Context;
use tonic::transport::Server;

use crate::{
    config::Config, engine::Gateway, grpc::pb::file_gateway_server::FileGatewayServer,
    scan::yara::YaraEngine, storage::Storage,
};

/// Compares secrets without leaking how many leading bytes matched.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("pdf-check") => {
            let (Some(input), Some(output)) = (args.get(2), args.get(3)) else {
                anyhow::bail!("usage: file-gateway pdf-check <in.pdf> <out.pdf>");
            };
            return scan::pdf::run_child(input.as_ref(), output.as_ref());
        }
        Some("healthcheck") => {
            // For Docker HEALTHCHECK: GET /readyz on the HTTP port, exit 0 when ready.
            let addr = std::env::var("GATEWAY_HTTP_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into()).replace("0.0.0.0", "127.0.0.1");
            let ok = tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let Ok(Ok(mut s)) = tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(&addr)).await else {
                    return false;
                };
                let req = format!("GET /readyz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
                if s.write_all(req.as_bytes()).await.is_err() {
                    return false;
                }
                let mut head = [0u8; 16];
                matches!(tokio::time::timeout(Duration::from_secs(10), s.read(&mut head)).await, Ok(Ok(n)) if n >= 12 && &head[9..12] == b"200")
            });
            std::process::exit(if ok { 0 } else { 1 });
        }
        Some("version") | Some("--version") => {
            println!("file-gateway {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => {}
    }

    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(serve())
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("signal handler");
    tokio::select! {
        _ = ctrl_c => {},
        _ = term.recv() => {},
    }
    tracing::info!("shutting down");
}

async fn serve() -> anyhow::Result<()> {
    let cfg = Config::from_env()?;
    std::fs::create_dir_all(&cfg.work_dir)
        .with_context(|| format!("work dir {}", cfg.work_dir.display()))?;
    let storage = cfg.s3.as_ref().map(Storage::new).transpose()?;
    let gw = Arc::new(Gateway {
        yara: Arc::new(YaraEngine::new(cfg.yara_rules_dir.clone())),
        storage,
        cfg: cfg.clone(),
        verdicts: Default::default(),
    });

    let h = gw.health().await;
    tracing::info!(
        grpc = %cfg.grpc_addr, http = ?cfg.http_addr, clamav = cfg.clamav_enabled, clamav_up = h.clamav.up,
        yara = cfg.yara_enabled, yara_up = h.yara.up, storage = h.storage.enabled, auth = cfg.api_token.is_some(),
        "file-gateway {} starting", env!("CARGO_PKG_VERSION")
    );

    // Standard grpc.health.v1, kept in step with readiness (for Docker / k8s probes).
    let (reporter, health_svc) = tonic_health::server::health_reporter();
    {
        let gw = gw.clone();
        let reporter = reporter.clone();
        tokio::spawn(async move {
            loop {
                let ready = gw.health().await.ready;
                if ready {
                    reporter
                        .set_serving::<FileGatewayServer<grpc::Service>>()
                        .await;
                } else {
                    reporter
                        .set_not_serving::<FileGatewayServer<grpc::Service>>()
                        .await;
                }
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
    }
    let reflection = tonic_reflection::server::Builder::configure()
        .register_encoded_file_descriptor_set(grpc::pb::FILE_DESCRIPTOR_SET)
        .build_v1()?;

    let svc = tonic::service::interceptor::InterceptedService::new(
        FileGatewayServer::new(grpc::Service { gw: gw.clone() })
            .max_decoding_message_size(4 * 1024 * 1024)
            .max_encoding_message_size(64 * 1024 * 1024),
        grpc::auth_interceptor(cfg.api_token.clone()),
    );

    let grpc_server = Server::builder()
        .timeout(Duration::from_secs(900))
        .add_service(health_svc)
        .add_service(reflection)
        .add_service(svc)
        .serve_with_shutdown(cfg.grpc_addr, shutdown_signal());

    match cfg.http_addr {
        Some(addr) => {
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind {addr}"))?;
            let http_server =
                axum::serve(listener, http::router(gw)).with_graceful_shutdown(shutdown_signal());
            tokio::try_join!(
                async { grpc_server.await.map_err(anyhow::Error::from) },
                async { http_server.await.map_err(anyhow::Error::from) }
            )?;
        }
        None => grpc_server.await?,
    }
    Ok(())
}
