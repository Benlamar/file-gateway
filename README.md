# file-gateway

A small Rust service that handles **untrusted files** for any project:
checks the real file type, scans with **ClamAV** and **YARA-X**, inspects
**PDF structure** (JavaScript, launch actions, embedded files, XFA,
RichMedia), and turns PDFs into **page images** (stored in S3/MinIO or
returned inline). Talk to it over **gRPC** (any language) or a small
**HTTP/JSON** API.

It is project-agnostic: no database, no knowledge of the caller's data. A
compromised gateway holds nothing but ClamAV access and (optionally) write
access to one storage bucket.

## What it needs

| | |
|---|---|
| `pdftoppm` / `pdfinfo` (poppler-utils) | required for rendering; in the Docker image |
| ClamAV (`clamd`) | optional; set `CLAMAV_ENABLED=false` to run without it |
| S3 / MinIO | optional; only for STORE mode (otherwise pages come back inline) |
| YARA | nothing to install: YARA-X is built in, rules are files in `rules/` |

No database, no Redis, no queue, no state between requests (apart from a
short in-memory cache of clean verdicts). Run one or several copies; any
copy can serve any request.

## Quick start

```bash
docker compose -f docker-compose.example.yml up -d --build      # gateway + ClamAV
curl -s localhost:8080/readyz                                    # health
curl -s -X POST --data-binary @some.pdf 'localhost:8080/v1/scan?filename=some.pdf'
```

Locally without Docker (needs `pdftoppm`/`pdfinfo` from poppler-utils):

```bash
cargo build --release
CLAMAV_ENABLED=false ./target/release/file-gateway    # gRPC :50051, HTTP :8080
```

## What a scan does

1. size limit, then the **real type from the bytes** (a renamed `.exe` is not a PDF).
   Accepted by default: PDF, PNG, JPEG, TIFF, WebP, XLSX, XLS. Also checked
   when a caller lists them in `types`: DOCX, GIF, audio (MP3, WAV, Ogg, M4A,
   AAC, WebM) and video (MP4, MOV, WebM). These are scanned (ClamAV + YARA),
   never rendered. For DOCX/XLSX the relationship parts are decompressed and
   scanned too, to catch remote templates and external objects. The verdict
   carries `detected_mime`, so callers can store a file under its real type
2. **ClamAV** (clamd over TCP)
3. **PDF structure check** - the PDF is parsed (in a separate, time-limited
   process) and every object is inspected; compressed object streams and
   `#xx`-escaped names are seen as they are
4. **YARA-X** rules on the file and on the decompressed PDF

| Result | Meaning |
|---|---|
| `clean` | passed every scanner that was on |
| `blocked` | a scanner flagged it (`findings` says which and why) |
| `scan_failed` | a scanner that is on could not scan (down, timeout). **Never treat as clean.** |
| `rejected` | wrong type, too large, empty, or a policy the gateway does not allow |

`ProcessDocument` only renders after a `clean` verdict; nothing is stored otherwise.

Tested against 293 real documents (scanned business documents, spreadsheets,
images: 0 flagged) and 11 malicious samples (all caught: JavaScript plain /
hex-obfuscated / hidden in a compressed object stream, Launch, attached
file, XFA, script in PNG, PDF hidden in JPEG, embedded Windows program,
unparseable PDF, `.exe` renamed `.pdf`). Rendered pages have exactly the
same pixels and DPI as `pdftoppm -png -r 200`; with `PNG_ENCODER=pdftoppm`
they are byte-identical too.

## Speed

Pages render in parallel, one `pdftoppm` per page (`RENDER_WORKERS` at a
time; a free worker takes the next page), and stream back in page order as
soon as each is ready. For PNG, `pdftoppm` writes raw pixels and the gateway
compresses them: on 300 dpi scans about 80% of `pdftoppm`'s own time is PNG
compression, and the gateway's encoder does it about 5x faster with files of
the same size. ClamAV runs at the same time as the PDF check and YARA-X. A
clean verdict is reused for `VERDICT_CACHE_SEC` for the same bytes, scanner
switches and rule set, so a file scanned at upload is not scanned again when
it is rendered.

Measured on 4 real scanned documents (28 pages, 8 cores): 8.2 s, against
21.8 s for running `pdftoppm -png` over parallel page ranges, with identical
pixels.

## API

Contract: [`proto/filegateway/v1/file_gateway.proto`](proto/filegateway/v1/file_gateway.proto).
gRPC reflection is on, so `grpcurl -plaintext localhost:50051 list` works
without the file. Standard `grpc.health.v1` is served too.

| RPC | |
|---|---|
| `ScanFile(stream UploadChunk) -> ScanResult` | verdict only |
| `ProcessDocument(stream UploadChunk) -> stream ProcessEvent` | progress, scan verdict, one `Page` per page, `Done` |
| `Health() -> HealthResponse` | scanners, storage, renderer, defaults |

Uploads are streamed: first message `FileInfo`, then the bytes in chunks of
up to 1 MiB. In `INLINE` mode pages come back in the `Page` events (raise
the client's max receive size, e.g. 64 MB); in `STORE` mode they are written
to `<S3_PREFIX>/<object_prefix>/page-0001.png` and only keys are returned.

HTTP (scan and health only):

| | |
|---|---|
| `GET /healthz` | liveness |
| `GET /readyz` | health JSON; 503 when not ready |
| `POST /v1/scan?filename=&types=pdf,png&clamav=&yara=&max_file_mb=` | raw file body -> JSON verdict (503 on `scan_failed`) |

Auth: if `GATEWAY_API_TOKEN` is set, every call needs
`authorization: Bearer <token>` (gRPC metadata or HTTP header).

## Clients

**Python / FastAPI** - [`examples/python/client.py`](examples/python/client.py)
(stub generation command at the top). Inside FastAPI, keep one channel for
the app's lifetime and call the same functions.

**Go**

```bash
protoc -I proto --go_out=. --go-grpc_out=. \
  --go_opt=Mfilegateway/v1/file_gateway.proto=yourmodule/gen/filegatewayv1 \
  --go-grpc_opt=Mfilegateway/v1/file_gateway.proto=yourmodule/gen/filegatewayv1 \
  proto/filegateway/v1/file_gateway.proto
```

```go
stream, _ := client.ScanFile(ctx)
stream.Send(&pb.UploadChunk{Part: &pb.UploadChunk_Info{Info: &pb.FileInfo{Filename: name, SizeBytes: uint64(len(data))}}})
for off := 0; off < len(data); off += 1 << 20 {
    end := min(off+1<<20, len(data))
    stream.Send(&pb.UploadChunk{Part: &pb.UploadChunk_Data{Data: data[off:end]}})
}
res, err := stream.CloseAndRecv()   // res.Outcome == pb.Outcome_OUTCOME_CLEAN ?
```

**Any app**: if your app has its own admin switches for ClamAV / YARA, send
them in `FileInfo.policy` with each request (the gateway must run with
`GATEWAY_ALLOW_CLIENT_DISABLE=true` for "off" to be accepted). Add a label
such as `caller=<your-app>` so the gateway's logs show who sent each file.
Treat `scan_failed`, and any error reaching the gateway, as "not accepted".

## Configuration (environment)

| Variable | Default | |
|---|---|---|
| `GATEWAY_GRPC_ADDR` | `0.0.0.0:50051` | |
| `GATEWAY_HTTP_ADDR` | `0.0.0.0:8080` | `off` disables HTTP |
| `GATEWAY_API_TOKEN` | - | require `Bearer` token |
| `CLAMAV_ENABLED` / `CLAMAV_ADDR` | `true` / `127.0.0.1:3310` | clamd's `StreamMaxLength` defaults to 25M: raise it (`CLAMD_CONF_StreamMaxLength=100M` in the clamav container) or larger files give `scan_failed` |
| `YARA_ENABLED` / `YARA_RULES_DIR` | `true` / `./rules` | rules reload automatically on change; the PDF structure check follows `YARA_ENABLED` |
| `GATEWAY_ALLOW_CLIENT_DISABLE` | `false` | may callers switch a scanner off per request |
| `MAX_FILE_MB` | `100` | callers can only lower it |
| `MAX_PAGES` | `200` | refused before rendering |
| `MAX_PAGE_PIXELS` | `60000000` | per page, checked before rendering |
| `RENDER_DPI` / `MAX_RENDER_DPI` | `200` / `400` | |
| `SCAN_TIMEOUT_SEC` / `PDF_CHECK_TIMEOUT_SEC` / `RENDER_TIMEOUT_SEC` | `60` / `45` / `300` | |
| `RENDER_WORKERS` | CPU count, max 8 | pages rendered at the same time |
| `PNG_ENCODER` | `rust` | `rust`: same pixels, faster; `pdftoppm`: byte-identical to pdftoppm's PNG |
| `VERDICT_CACHE_SEC` | `300` | reuse a CLEAN verdict for identical bytes + policy + rules; `0` = off |
| `S3_ENDPOINT`, `S3_BUCKET`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`, `S3_REGION`, `S3_PREFIX` | - | enables STORE mode |
| `WORK_DIR` | system temp | scratch files (deleted after each request) |
| `RUST_LOG` | `info` | JSON logs; every scan is logged with sha256, outcome, findings and caller labels |

## Security model

- Runs as non-root, read-only root filesystem, all capabilities dropped,
  `no-new-privileges` (see `docker-compose.example.yml`).
- Hostile-input work is isolated: the PDF parser runs in a child process
  with no environment and a time limit; rendering runs in `pdftoppm` with a
  time limit; page count and page pixel size are checked before rendering.
- Fails closed: a scanner that is on but unavailable gives `scan_failed`,
  never `clean`; rules that do not compile make YARA "not ready".
- Give the S3 user write access to one bucket/prefix only.

## Layout

```
proto/filegateway/v1/file_gateway.proto   API contract
src/main.rs        startup, subcommands (pdf-check, healthcheck, version)
src/config.rs      environment settings
src/engine.rs      scan pipeline + health (shared by gRPC and HTTP)
src/grpc.rs        gRPC service, auth
src/http.rs        HTTP API
src/render.rs      pdfinfo / pdftoppm, image pass-through
src/storage.rs     S3-compatible storage
src/scan/          filetype, clamav, pdf (structure check), yara (YARA-X)
rules/             YARA rules (pdf, polyglot, office)
examples/python/   client
```

## Status

Built and tested locally (unit tests, real-file and malicious-sample
parity, pixel-identical rendering, auth, policy). Not yet exercised: real
ClamAV (tested against a protocol-faithful fake), STORE mode against a real
MinIO, and the Docker image build. For adopting it in an existing app, a
safe pattern is a switch with three modes: off, shadow (the app still
decides; the gateway's verdict and pages are only compared and logged) and on.
