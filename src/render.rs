//! Document -> page images.
//!
//! PDFs are rendered with poppler's pdftoppm (PNG, 200 DPI by default). Each
//! page is its own pdftoppm child process with a time limit; up to
//! `render_workers` run at once and the next page starts as soon as one
//! finishes, so a slow page does not hold up the others. Pages are handed back in page order as soon as
//! they are ready. A page rendered alone is byte-identical to the same page
//! rendered in a range.
//!
//! Before rendering, one pdfinfo call reports the page count and every page's
//! size, so documents with too many pages or pages that would become
//! enormous images are refused without rendering anything.
//! PNG / JPEG uploads become a single page, unchanged.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, anyhow, bail};
use sha2::{Digest, Sha256};
use tokio::{process::Command, sync::mpsc, task::JoinSet};

use crate::{config::Config, scan::filetype::Kind};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Png,
    Jpeg,
}

#[derive(Clone, Debug)]
pub struct RenderRequest {
    pub dpi: u32,
    pub format: Format,
    pub max_pages: u32,
    pub jpeg_quality: u32,
}

#[derive(Clone, Debug)]
pub struct PageImage {
    pub number: u32,
    pub width: u32,
    pub height: u32,
    pub format: Format,
    pub sha256: String,
    pub data: Vec<u8>,
}

/// A refusal the caller should see as "rejected" (not a gateway failure).
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Refused(pub String);

async fn run(
    cmd: &mut Command,
    limit: Duration,
    what: &str,
) -> anyhow::Result<std::process::Output> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let child = cmd.spawn().with_context(|| format!("start {what}"))?;
    let out = tokio::time::timeout(limit, child.wait_with_output())
        .await
        .map_err(|_| anyhow!("{what} took longer than {}s", limit.as_secs()))??;
    Ok(out)
}

/// Page count and each page's size in points, from one pdfinfo call
/// (`-l max_pages` lists at most that many pages; pdfinfo clamps it to the
/// real count).
async fn page_sizes(
    cfg: &Config,
    pdf: &Path,
    max_pages: u32,
) -> anyhow::Result<(u32, Vec<(f64, f64)>)> {
    let out = run(
        Command::new(&cfg.pdfinfo)
            .args(["-f", "1", "-l", &max_pages.to_string()])
            .arg(pdf),
        Duration::from_secs(60),
        "pdfinfo",
    )
    .await?;
    if !out.status.success() {
        return Err(Refused("The PDF could not be opened for rendering.".into()).into());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let pages: u32 = text
        .lines()
        .find_map(|l| l.strip_prefix("Pages:"))
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| anyhow!("pdfinfo reported no page count"))?;
    if pages == 0 {
        return Err(Refused("The PDF has no pages.".into()).into());
    }
    if pages > max_pages {
        return Err(Refused(format!(
            "The PDF has {pages} pages; the limit is {max_pages}."
        ))
        .into());
    }
    // "Page    3 size: 595.276 x 841.89 pts (A4)"
    let mut sizes = Vec::new();
    for line in text
        .lines()
        .filter(|l| l.starts_with("Page") && l.contains(" size:"))
    {
        let dims = line.split(" size:").nth(1).unwrap_or("");
        let mut parts = dims.split_whitespace();
        let w = parts.next().and_then(|v| v.parse().ok());
        let _x = parts.next();
        let h = parts.next().and_then(|v| v.parse().ok());
        if let (Some(w), Some(h)) = (w, h) {
            sizes.push((w, h));
        }
    }
    Ok((pages, sizes))
}

fn sha(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Renders the whole document and returns every page.
pub async fn render(
    cfg: &Config,
    kind: Kind,
    data: &[u8],
    req: &RenderRequest,
) -> anyhow::Result<Vec<PageImage>> {
    let (tx, mut rx) = mpsc::channel(64);
    let collect = async {
        let mut pages = Vec::new();
        while let Some(p) = rx.recv().await {
            pages.push(p);
        }
        pages
    };
    let (res, pages) = tokio::join!(render_into(cfg, kind, data, req, tx), collect);
    res?;
    Ok(pages)
}

/// Renders the document and sends each page to `sink` in page order as soon
/// as it and every page before it are done. Returns the page count. If the
/// receiver goes away, rendering stops.
pub async fn render_into(
    cfg: &Config,
    kind: Kind,
    data: &[u8],
    req: &RenderRequest,
    sink: mpsc::Sender<PageImage>,
) -> anyhow::Result<u32> {
    match kind {
        Kind::Png | Kind::Jpeg => {
            let size = imagesize::blob_size(data)
                .map_err(|e| Refused(format!("The image could not be read: {e}")))?;
            let (w, h) = (size.width as u64, size.height as u64);
            if w * h > cfg.max_page_pixels {
                bail!(Refused(format!(
                    "The image is {w} x {h} pixels; the limit is {} pixels.",
                    cfg.max_page_pixels
                )));
            }
            let format = if kind == Kind::Png {
                Format::Png
            } else {
                Format::Jpeg
            };
            let _ = sink
                .send(PageImage {
                    number: 1,
                    width: w as u32,
                    height: h as u32,
                    format,
                    sha256: sha(data),
                    data: data.to_vec(),
                })
                .await;
            Ok(1)
        }
        Kind::Pdf => tokio::time::timeout(cfg.render_timeout, render_pdf(cfg, data, req, sink))
            .await
            .map_err(|_| anyhow!("rendering took longer than {}s", cfg.render_timeout.as_secs()))?,
        other => bail!(Refused(format!(
            "{} files cannot be turned into page images; only PDF, PNG and JPEG.",
            other.name()
        ))),
    }
}

/// What one page job needs; owned so it can run on its own task.
#[derive(Clone)]
struct PageJob {
    rust_png: bool,
    pdftoppm: String,
    pdf: PathBuf,
    dir: PathBuf,
    dpi: u32,
    format: Format,
    jpeg_quality: u32,
    limit: Duration,
}

impl PageJob {
    async fn run(self, number: u32) -> anyhow::Result<PageImage> {
        let stem = self.dir.join(format!("p{number}"));
        let mut cmd = Command::new(&self.pdftoppm);
        cmd.args([
            "-r",
            &self.dpi.to_string(),
            "-f",
            &number.to_string(),
            "-l",
            &number.to_string(),
            "-singlefile",
        ]);
        let ext = match self.format {
            // Raw pixels (PPM); compressed to PNG below.
            Format::Png if self.rust_png => "ppm",
            Format::Png => {
                cmd.arg("-png");
                "png"
            }
            Format::Jpeg => {
                cmd.args([
                    "-jpeg",
                    "-jpegopt",
                    &format!("quality={}", self.jpeg_quality),
                ]);
                "jpg"
            }
        };
        cmd.arg(&self.pdf).arg(&stem);
        let out = run(&mut cmd, self.limit, "pdftoppm").await?;
        if !out.status.success() {
            bail!(
                "pdftoppm failed on page {number}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let path = stem.with_extension(ext);
        let bytes = tokio::fs::read(&path)
            .await
            .with_context(|| format!("page {number} was not written"))?;
        let _ = tokio::fs::remove_file(&path).await; // free scratch space early
        let bytes = if ext == "ppm" {
            let dpi = self.dpi;
            tokio::task::spawn_blocking(move || ppm_to_png(&bytes, dpi))
                .await
                .map_err(|e| anyhow!("png task: {e}"))?
                .with_context(|| format!("page {number}: encode png"))?
        } else {
            bytes
        };
        let size = imagesize::blob_size(&bytes).map_err(|e| anyhow!("page {number}: {e}"))?;
        Ok(PageImage {
            number,
            width: size.width as u32,
            height: size.height as u32,
            format: self.format,
            sha256: sha(&bytes),
            data: bytes,
        })
    }
}

async fn render_pdf(
    cfg: &Config,
    data: &[u8],
    req: &RenderRequest,
    sink: mpsc::Sender<PageImage>,
) -> anyhow::Result<u32> {
    let dir = tempfile::Builder::new()
        .prefix("render-")
        .tempdir_in(&cfg.work_dir)
        .context("temp dir")?;
    let pdf = dir.path().join("in.pdf");
    tokio::fs::write(&pdf, data).await?;

    let (pages, sizes) = page_sizes(cfg, &pdf, req.max_pages).await?;
    for (i, (w, h)) in sizes.iter().enumerate() {
        let px = (w / 72.0 * req.dpi as f64) * (h / 72.0 * req.dpi as f64);
        if px > cfg.max_page_pixels as f64 {
            bail!(Refused(format!(
                "Page {} would be {:.0} megapixels at {} DPI; the limit is {} megapixels.",
                i + 1,
                px / 1e6,
                req.dpi,
                cfg.max_page_pixels / 1_000_000
            )));
        }
    }

    let job = PageJob {
        rust_png: cfg.png_encoder_rust,
        pdftoppm: cfg.pdftoppm.clone(),
        pdf,
        dir: dir.path().to_path_buf(),
        dpi: req.dpi,
        format: req.format,
        jpeg_quality: req.jpeg_quality,
        limit: cfg.render_timeout,
    };
    let workers = cfg.render_workers.max(1);
    let mut running = JoinSet::new();
    let mut next = 1u32;
    let mut ready: BTreeMap<u32, PageImage> = BTreeMap::new();
    let mut emit = 1u32;
    while emit <= pages {
        while running.len() < workers && next <= pages {
            let (j, n) = (job.clone(), next);
            running.spawn(async move { (n, j.run(n).await) });
            next += 1;
        }
        let Some(done) = running.join_next().await else {
            bail!("rendering stopped before page {emit}");
        };
        let (n, page) = done.map_err(|e| anyhow!("render task: {e}"))?;
        ready.insert(n, page?); // any page failing fails the document; JoinSet drop kills the rest
        while let Some(p) = ready.remove(&emit) {
            if sink.send(p).await.is_err() {
                return Ok(emit - 1); // receiver gone: stop
            }
            emit += 1;
        }
    }
    drop(dir);
    Ok(pages)
}

/// Turns pdftoppm's raw output (binary PPM "P6", or PGM "P5") into a PNG with
/// the same pixels and the same pHYs (DPI) chunk pdftoppm itself writes.
fn ppm_to_png(raw: &[u8], dpi: u32) -> anyhow::Result<Vec<u8>> {
    // Header: magic, width, height, maxval, each separated by whitespace
    // (comments are not written by pdftoppm), then one whitespace byte.
    let mut fields = Vec::with_capacity(4);
    let mut i = 0;
    while fields.len() < 4 {
        while i < raw.len() && raw[i].is_ascii_whitespace() {
            i += 1;
        }
        let start = i;
        while i < raw.len() && !raw[i].is_ascii_whitespace() {
            i += 1;
        }
        anyhow::ensure!(start < i, "truncated PPM header");
        fields.push(std::str::from_utf8(&raw[start..i])?);
    }
    i += 1;
    let color = match fields[0] {
        "P6" => png::ColorType::Rgb,
        "P5" => png::ColorType::Grayscale,
        other => bail!("unexpected pdftoppm output {other:?}"),
    };
    let (w, h): (u32, u32) = (fields[1].parse()?, fields[2].parse()?);
    anyhow::ensure!(fields[3] == "255", "unexpected PPM maxval {}", fields[3]);
    let channels = if color == png::ColorType::Rgb { 3 } else { 1 };
    let want = w as usize * h as usize * channels;
    let px = raw.get(i..i + want).ok_or_else(|| anyhow!("truncated PPM data"))?;

    let ppm = (dpi as f64 / 0.0254).round() as u32; // pixels per metre, as pdftoppm writes
    let mut out = Vec::with_capacity(want / 4);
    let mut enc = png::Encoder::new(&mut out, w, h);
    enc.set_color(color);
    enc.set_depth(png::BitDepth::Eight);
    enc.set_compression(png::Compression::Balanced);
    enc.set_filter(png::Filter::Adaptive);
    enc.set_pixel_dims(Some(png::PixelDimensions {
        xppu: ppm,
        yppu: ppm,
        unit: png::Unit::Meter,
    }));
    let mut writer = enc.write_header()?;
    writer.write_image_data(px)?;
    writer.finish()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ppm_to_png_keeps_pixels_and_dpi() {
        let (w, h) = (3u32, 2u32);
        let px: Vec<u8> = (0..(w * h * 3) as u8).collect();
        let mut raw = format!("P6\n{w} {h}\n255\n").into_bytes();
        raw.extend_from_slice(&px);
        let png_bytes = ppm_to_png(&raw, 200).unwrap();
        let dec = png::Decoder::new(std::io::Cursor::new(png_bytes));
        let mut reader = dec.read_info().unwrap();
        let dims = reader.info().pixel_dims.unwrap();
        assert_eq!((dims.xppu, dims.yppu), (7874, 7874));
        let mut buf = vec![0; reader.output_buffer_size().unwrap()];
        let frame = reader.next_frame(&mut buf).unwrap();
        assert_eq!((frame.width, frame.height), (w, h));
        assert_eq!(&buf[..frame.buffer_size()], &px[..]);
    }

    #[test]
    fn ppm_to_png_rejects_truncated() {
        assert!(ppm_to_png(b"P6\n10 10\n255\n\x00\x01", 200).is_err());
    }
}
