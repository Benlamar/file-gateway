//! Structural PDF check: parses the PDF (lopdf) and reports active content a
//! document never needs - JavaScript, launch actions, embedded files, XFA
//! forms, RichMedia. Names hidden in compressed object streams or written
//! with #xx escapes are seen as what they are, because the parser decodes
//! them. Also produces a copy with streams decompressed, for the YARA rules.
//!
//! Parsing hostile files is the risky part, so it runs in a separate process
//! (this same binary, `file-gateway pdf-check <in> <out>`) that is killed if
//! it exceeds its time limit.

use std::{path::Path, process::Stdio, time::Duration};

use anyhow::{Context, anyhow};
use lopdf::{Document, Object};
use serde::{Deserialize, Serialize};
use tokio::process::Command;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct PdfFinding {
    pub rule: String,
    pub description: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct PdfReport {
    pub findings: Vec<PdfFinding>,
    /// Written next to the report when the PDF could be decompressed.
    pub expanded: bool,
}

const JAVASCRIPT: (&str, &str) = ("PDF_JavaScript", "PDF contains JavaScript");
const LAUNCH: (&str, &str) = ("PDF_Launch_Action", "PDF can launch a program or file");
const EMBEDDED: (&str, &str) = (
    "PDF_Embedded_File",
    "PDF carries an attached / embedded file",
);
const XFA: (&str, &str) = (
    "PDF_XFA_Form",
    "PDF contains an XFA form (can carry scripts)",
);
const RICHMEDIA: (&str, &str) = ("PDF_RichMedia", "PDF contains Flash / RichMedia content");
const UNREADABLE: (&str, &str) = (
    "PDF_Unreadable",
    "PDF could not be parsed (damaged or malformed)",
);

fn name_is(o: &Object, n: &[u8]) -> bool {
    matches!(o, Object::Name(x) if x.as_slice() == n)
}

/// Walks one object (dictionaries and arrays inside it too, not references).
fn walk(o: &Object, found: &mut Vec<(&'static str, &'static str)>, depth: usize) {
    if depth > 64 {
        return; // absurd nesting: stop, the rest of the objects are still checked
    }
    let dict = match o {
        Object::Dictionary(d) => d,
        Object::Stream(s) => &s.dict,
        Object::Array(a) => {
            for x in a {
                walk(x, found, depth + 1);
            }
            return;
        }
        _ => return,
    };
    let s = dict.get(b"S").ok();
    let t = dict.get(b"Type").ok();
    if dict.has(b"JS") || s.is_some_and(|s| name_is(s, b"JavaScript")) {
        found.push(JAVASCRIPT);
    }
    if s.is_some_and(|s| name_is(s, b"Launch")) {
        found.push(LAUNCH);
    }
    if dict.has(b"EF") || t.is_some_and(|t| name_is(t, b"EmbeddedFile")) {
        found.push(EMBEDDED);
    }
    if dict.has(b"XFA") {
        found.push(XFA);
    }
    if s.is_some_and(|s| name_is(s, b"RichMedia"))
        || dict.has(b"RichMediaContent")
        || t.is_some_and(|t| name_is(t, b"RichMediaContent"))
    {
        found.push(RICHMEDIA);
    }
    for (k, v) in dict.iter() {
        // The document's name tree: /Names << /JavaScript ... /EmbeddedFiles ... >>
        if k.as_slice() == b"JavaScript" {
            found.push(JAVASCRIPT);
        }
        if k.as_slice() == b"EmbeddedFiles" {
            found.push(EMBEDDED);
        }
        walk(v, found, depth + 1);
    }
}

/// The check itself (runs in the child process).
pub fn check_bytes(data: &[u8]) -> (Vec<PdfFinding>, Option<Vec<u8>>) {
    let mut doc = match Document::load_mem(data) {
        Ok(d) => d,
        Err(_) => {
            return (
                vec![PdfFinding {
                    rule: UNREADABLE.0.into(),
                    description: UNREADABLE.1.into(),
                }],
                None,
            );
        }
    };
    if doc.is_encrypted() {
        // Owner-password-only PDFs open with an empty user password; that
        // also decrypts object streams so their objects can be checked.
        let _ = doc.decrypt("");
    }
    let mut found = Vec::new();
    for obj in doc.objects.values() {
        walk(obj, &mut found, 0);
    }
    found.sort();
    found.dedup();
    let findings = found
        .into_iter()
        .map(|(r, d)| PdfFinding {
            rule: r.into(),
            description: d.into(),
        })
        .collect();

    doc.decompress();
    let mut expanded = Vec::new();
    let expanded = doc.save_to(&mut expanded).ok().map(|_| expanded);
    (findings, expanded)
}

/// Child-process entry point: `file-gateway pdf-check <in.pdf> <out.pdf>`.
pub fn run_child(input: &Path, output: &Path) -> anyhow::Result<()> {
    let data = std::fs::read(input)?;
    let (findings, expanded) = check_bytes(&data);
    let mut report = PdfReport {
        findings,
        expanded: false,
    };
    if let Some(e) = expanded {
        std::fs::write(output, e)?;
        report.expanded = true;
    }
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}

/// Runs the check in a child process with a time limit. Returns the findings
/// and the decompressed copy (if any).
pub async fn check(
    data: &[u8],
    work_dir: &Path,
    limit: Duration,
) -> anyhow::Result<(Vec<PdfFinding>, Option<Vec<u8>>)> {
    let dir = tempfile::Builder::new()
        .prefix("pdfcheck-")
        .tempdir_in(work_dir)
        .context("temp dir")?;
    let input = dir.path().join("in.pdf");
    let output = dir.path().join("out.pdf");
    tokio::fs::write(&input, data).await?;
    let exe = std::env::current_exe().context("own path")?;
    let child = Command::new(exe)
        .arg("pdf-check")
        .arg(&input)
        .arg(&output)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("start pdf check")?;
    let out = tokio::time::timeout(limit, child.wait_with_output())
        .await
        .map_err(|_| anyhow!("PDF structure check took longer than {}s", limit.as_secs()))??;
    if !out.status.success() {
        // A crash or abort while parsing is itself a strong sign of a hostile file.
        return Ok((
            vec![PdfFinding {
                rule: UNREADABLE.0.into(),
                description: UNREADABLE.1.into(),
            }],
            None,
        ));
    }
    let report: PdfReport = serde_json::from_slice(&out.stdout).context("pdf check report")?;
    let expanded = if report.expanded {
        tokio::fs::read(&output).await.ok()
    } else {
        None
    };
    Ok((report.findings, expanded))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use lopdf::{Dictionary, dictionary};

    /// A minimal valid one-page PDF, with an optional extra catalog entry.
    pub fn sample_pdf(extra: Option<(&str, Object)>, compressed_objects: bool) -> Vec<u8> {
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let page_id = doc.add_object(dictionary! { "Type" => "Page", "Parent" => pages_id, "MediaBox" => vec![0.into(), 0.into(), 200.into(), 200.into()] });
        doc.objects.insert(
            pages_id,
            Object::Dictionary(
                dictionary! { "Type" => "Pages", "Kids" => vec![page_id.into()], "Count" => 1 },
            ),
        );
        let mut catalog = dictionary! { "Type" => "Catalog", "Pages" => pages_id };
        if let Some((k, v)) = extra {
            catalog.set(k, v);
        }
        let catalog_id = doc.add_object(catalog);
        doc.trailer.set("Root", catalog_id);
        let mut out = Vec::new();
        if compressed_objects {
            doc.save_modern(&mut out).unwrap();
        } else {
            doc.save_to(&mut out).unwrap();
        }
        out
    }

    fn rules(data: &[u8]) -> Vec<String> {
        check_bytes(data).0.into_iter().map(|f| f.rule).collect()
    }

    #[test]
    fn finds_active_content() {
        let js = Object::Dictionary(
            dictionary! { "S" => "JavaScript", "JS" => Object::string_literal("app.alert(1)") },
        );
        assert!(
            rules(&sample_pdf(None, false)).is_empty(),
            "clean PDF flagged"
        );
        assert_eq!(
            rules(&sample_pdf(Some(("OpenAction", js.clone())), false)),
            vec!["PDF_JavaScript"]
        );
        assert_eq!(
            rules(&sample_pdf(Some(("OpenAction", js)), true)),
            vec!["PDF_JavaScript"],
            "compressed object stream"
        );
        let launch = Object::Dictionary(
            dictionary! { "S" => "Launch", "F" => Object::string_literal("cmd.exe") },
        );
        assert_eq!(
            rules(&sample_pdf(Some(("OpenAction", launch)), false)),
            vec!["PDF_Launch_Action"]
        );
        let names = Object::Dictionary(dictionary! { "EmbeddedFiles" => Dictionary::new() });
        assert_eq!(
            rules(&sample_pdf(Some(("Names", names)), false)),
            vec!["PDF_Embedded_File"]
        );
        let acro = Object::Dictionary(
            dictionary! { "Fields" => Vec::<Object>::new(), "XFA" => vec![Object::string_literal("template"), Object::string_literal("<xdp/>")] },
        );
        assert_eq!(
            rules(&sample_pdf(Some(("AcroForm", acro)), false)),
            vec!["PDF_XFA_Form"]
        );
        assert_eq!(
            rules(b"%PDF-1.7\nthis is not a pdf at all"),
            vec!["PDF_Unreadable"]
        );
    }
}
