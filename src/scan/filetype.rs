//! Real file type from the file's own bytes, never from its name.

use std::io::Cursor;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Pdf,
    Png,
    Jpeg,
    Tiff,
    Webp,
    Xlsx,
    Xls,
    Docx,
    Gif,
    Mp3,
    Wav,
    Ogg,
    Webm,
    M4a,
    Mp4,
    Mov,
    Aac,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Pdf => "PDF",
            Kind::Png => "PNG",
            Kind::Jpeg => "JPEG",
            Kind::Tiff => "TIFF",
            Kind::Webp => "WebP",
            Kind::Xlsx => "Excel (.xlsx)",
            Kind::Xls => "Excel (.xls)",
            Kind::Docx => "Word (.docx)",
            Kind::Gif => "GIF",
            Kind::Mp3 => "MP3",
            Kind::Wav => "WAV",
            Kind::Ogg => "Ogg",
            Kind::Webm => "WebM",
            Kind::M4a => "M4A",
            Kind::Mp4 => "MP4",
            Kind::Mov => "QuickTime (.mov)",
            Kind::Aac => "AAC",
        }
    }

    /// Usual file extension, without the dot.
    pub fn ext(self) -> &'static str {
        match self {
            Kind::Pdf => "pdf",
            Kind::Png => "png",
            Kind::Jpeg => "jpg",
            Kind::Tiff => "tiff",
            Kind::Webp => "webp",
            Kind::Xlsx => "xlsx",
            Kind::Xls => "xls",
            Kind::Docx => "docx",
            Kind::Gif => "gif",
            Kind::Mp3 => "mp3",
            Kind::Wav => "wav",
            Kind::Ogg => "ogg",
            Kind::Webm => "webm",
            Kind::M4a => "m4a",
            Kind::Mp4 => "mp4",
            Kind::Mov => "mov",
            Kind::Aac => "aac",
        }
    }

    /// MIME type to store the file under, so a caller never has to trust the
    /// browser's Content-Type.
    pub fn mime(self) -> &'static str {
        match self {
            Kind::Pdf => "application/pdf",
            Kind::Png => "image/png",
            Kind::Jpeg => "image/jpeg",
            Kind::Tiff => "image/tiff",
            Kind::Webp => "image/webp",
            Kind::Xlsx => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            Kind::Xls => "application/vnd.ms-excel",
            Kind::Docx => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            Kind::Gif => "image/gif",
            Kind::Mp3 => "audio/mpeg",
            Kind::Wav => "audio/wav",
            Kind::Ogg => "audio/ogg",
            Kind::Webm => "video/webm",
            Kind::M4a => "audio/mp4",
            Kind::Mp4 => "video/mp4",
            Kind::Mov => "video/quicktime",
            Kind::Aac => "audio/aac",
        }
    }

    /// Office Open XML: a zip whose parts the scan also looks inside.
    pub fn is_ooxml(self) -> bool {
        matches!(self, Kind::Xlsx | Kind::Docx)
    }

    /// Accepted when the caller does not list types. Audio, video, GIF and
    /// Word are accepted only when a caller asks for them by name.
    pub const DEFAULT_ALLOWED: [Kind; 7] = [
        Kind::Pdf,
        Kind::Png,
        Kind::Jpeg,
        Kind::Tiff,
        Kind::Webp,
        Kind::Xlsx,
        Kind::Xls,
    ];
}

pub fn detect(data: &[u8]) -> Option<Kind> {
    if data.starts_with(b"%PDF-") {
        Some(Kind::Pdf)
    } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(Kind::Png)
    } else if data.len() >= 3 && data[..3] == [0xFF, 0xD8, 0xFF] {
        Some(Kind::Jpeg)
    } else if data.starts_with(b"II*\x00") || data.starts_with(b"MM\x00*") {
        Some(Kind::Tiff)
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some(Kind::Gif)
    } else if data.len() >= 12 && data.starts_with(b"RIFF") && &data[8..12] == b"WEBP" {
        Some(Kind::Webp)
    } else if data.len() >= 12 && data.starts_with(b"RIFF") && &data[8..12] == b"WAVE" {
        Some(Kind::Wav)
    } else if data.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        Some(Kind::Xls)
    } else if data.starts_with(b"PK\x03\x04") {
        ooxml_kind(data)
    } else if data.starts_with(b"OggS") {
        Some(Kind::Ogg)
    } else if data.starts_with(b"\x1A\x45\xDF\xA3") {
        is_webm(data).then_some(Kind::Webm)
    } else if data.len() >= 12 && &data[4..8] == b"ftyp" {
        iso_bmff_kind(&data[8..12])
    } else if data.starts_with(b"ID3") && data.len() >= 10 {
        Some(Kind::Mp3)
    } else if is_adts(data) {
        Some(Kind::Aac)
    } else if is_mpeg_audio_frame(data) {
        Some(Kind::Mp3)
    } else {
        None
    }
}

/// A zip is an Excel workbook when it has xl/workbook.xml, and a Word
/// document when it has word/document.xml; both need [Content_Types].xml.
fn ooxml_kind(data: &[u8]) -> Option<Kind> {
    let zip = zip::ZipArchive::new(Cursor::new(data)).ok()?;
    let (mut workbook, mut document, mut types) = (false, false, false);
    for name in zip.file_names().flatten() {
        match name.to_ascii_lowercase().as_str() {
            "xl/workbook.xml" => workbook = true,
            "word/document.xml" => document = true,
            "[content_types].xml" => types = true,
            _ => {}
        }
    }
    match (types, workbook, document) {
        (true, true, false) => Some(Kind::Xlsx),
        (true, false, true) => Some(Kind::Docx),
        _ => None,
    }
}

/// The relationship parts (`*.rels`) of an Office Open XML file, decompressed
/// and joined, so YARA can see where the document points (remote templates,
/// external OLE objects). Bounded: 1 MiB per part, 8 MiB in all, 512 parts.
pub fn ooxml_relationships(data: &[u8]) -> Vec<u8> {
    use std::io::Read;
    const PART: u64 = 1 << 20;
    const TOTAL: usize = 8 << 20;
    let mut out = Vec::new();
    let Ok(mut zip) = zip::ZipArchive::new(Cursor::new(data)) else {
        return out;
    };
    for i in 0..zip.len().min(512) {
        let Ok(entry) = zip.by_index(i) else { continue };
        if !entry
            .name()
            .is_ok_and(|n| n.to_ascii_lowercase().ends_with(".rels"))
        {
            continue;
        }
        let _ = entry.take(PART).read_to_end(&mut out);
        out.push(b'\n');
        if out.len() >= TOTAL {
            out.truncate(TOTAL);
            break;
        }
    }
    out
}

/// Matroska with DocType "webm" (what browsers record). Plain .mkv is not accepted.
fn is_webm(data: &[u8]) -> bool {
    let head = &data[..data.len().min(64)];
    head.windows(4).any(|w| w == b"webm")
}

/// ISO base media (MP4 family) by its major brand. HEIF/AVIF images and
/// 3GPP are not accepted.
fn iso_bmff_kind(brand: &[u8]) -> Option<Kind> {
    match brand {
        b"M4A " | b"M4B " => Some(Kind::M4a),
        b"qt  " => Some(Kind::Mov),
        b"isom" | b"iso2" | b"iso4" | b"iso5" | b"iso6" | b"mp41" | b"mp42" | b"avc1" | b"dash"
        | b"M4V " | b"MSNV" | b"mmp4" => Some(Kind::Mp4),
        _ => None,
    }
}

/// AAC in ADTS frames: 12-bit sync, layer 00, a valid sampling index, and a
/// second frame right where the first one says it ends.
fn is_adts(data: &[u8]) -> bool {
    let frame_len = |d: &[u8]| -> Option<usize> {
        if d.len() < 7 || d[0] != 0xFF || (d[1] & 0xF6) != 0xF0 || ((d[2] >> 2) & 0x0F) > 12 {
            return None;
        }
        let len =
            (((d[3] & 0x03) as usize) << 11) | ((d[4] as usize) << 3) | ((d[5] >> 5) as usize);
        (len >= 7).then_some(len)
    };
    match frame_len(data) {
        Some(n) if data.len() > n => frame_len(&data[n..]).is_some(),
        Some(n) => data.len() == n,
        None => false,
    }
}

/// MP3 without an ID3 tag: an MPEG audio frame header with valid fields.
fn is_mpeg_audio_frame(data: &[u8]) -> bool {
    if data.len() < 4 || data[0] != 0xFF || (data[1] & 0xE0) != 0xE0 {
        return false;
    }
    let version = (data[1] >> 3) & 0x03; // 01 is reserved
    let layer = (data[1] >> 1) & 0x03; // 00 is reserved (ADTS uses it)
    let bitrate = data[2] >> 4; // 1111 is invalid
    let rate = (data[2] >> 2) & 0x03; // 11 is reserved
    version != 1 && layer != 0 && bitrate != 0x0F && rate != 0x03
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn zip_with(names: &[&str]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            for n in names {
                z.start_file(*n, zip::write::SimpleFileOptions::default())
                    .unwrap();
                z.write_all(b"<x/>").unwrap();
            }
            z.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn detects_by_content() {
        assert_eq!(detect(b"%PDF-1.7\n"), Some(Kind::Pdf));
        assert_eq!(detect(b"\x89PNG\r\n\x1a\nxxxx"), Some(Kind::Png));
        assert_eq!(detect(&[0xFF, 0xD8, 0xFF, 0xE0]), Some(Kind::Jpeg));
        assert_eq!(detect(b"II*\x00abcd"), Some(Kind::Tiff));
        assert_eq!(detect(b"RIFF\0\0\0\0WEBPVP8 "), Some(Kind::Webp));
        assert_eq!(
            detect(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1x"),
            Some(Kind::Xls)
        );
        assert_eq!(detect(b"PK\x03\x04 not a workbook"), None);
        assert_eq!(detect(b"MZ\x90\x00 a windows program"), None);
        assert_eq!(detect(b"<html><script>"), None);
    }

    #[test]
    fn detects_office_zips() {
        let docx = zip_with(&["[Content_Types].xml", "word/document.xml"]);
        let xlsx = zip_with(&["[Content_Types].xml", "xl/workbook.xml"]);
        let plain = zip_with(&["readme.txt"]);
        let no_types = zip_with(&["word/document.xml"]);
        assert_eq!(detect(&docx), Some(Kind::Docx));
        assert_eq!(detect(&xlsx), Some(Kind::Xlsx));
        assert_eq!(detect(&plain), None);
        assert_eq!(detect(&no_types), None);
    }

    #[test]
    fn detects_images_audio_video() {
        assert_eq!(detect(b"GIF89a\x01\x00"), Some(Kind::Gif));
        assert_eq!(detect(b"GIF87a\x01\x00"), Some(Kind::Gif));
        assert_eq!(detect(b"RIFF\0\0\0\0WAVEfmt "), Some(Kind::Wav));
        assert_eq!(detect(b"OggS\x00\x02"), Some(Kind::Ogg));
        assert_eq!(
            detect(b"\x1A\x45\xDF\xA3\x9F\x42\x86\x81\x01\x42\x82\x84webm"),
            Some(Kind::Webm)
        );
        assert_eq!(
            detect(b"\x1A\x45\xDF\xA3\x9F\x42\x86\x81\x01\x42\x82\x88matroska"),
            None
        );
        assert_eq!(detect(b"\0\0\0\x20ftypisom\0\0\0\0"), Some(Kind::Mp4));
        assert_eq!(detect(b"\0\0\0\x20ftypmp42\0\0\0\0"), Some(Kind::Mp4));
        assert_eq!(detect(b"\0\0\0\x20ftypM4A \0\0\0\0"), Some(Kind::M4a));
        assert_eq!(detect(b"\0\0\0\x14ftypqt  \0\0\0\0"), Some(Kind::Mov));
        assert_eq!(detect(b"\0\0\0\x18ftypheic\0\0\0\0"), None);
        assert_eq!(detect(b"ID3\x04\x00\x00\x00\x00\x00\x00"), Some(Kind::Mp3));
        // MPEG-1 Layer III, 128 kbps, 44.1 kHz
        assert_eq!(detect(&[0xFF, 0xFB, 0x90, 0x64, 0, 0]), Some(Kind::Mp3));
        // invalid bitrate index
        assert_eq!(detect(&[0xFF, 0xFB, 0xF0, 0x64]), None);
    }

    #[test]
    fn detects_adts_aac() {
        // two back-to-back 8-byte ADTS frames (header 7 + 1 byte payload)
        let frame = [0xFF, 0xF1, 0x50, 0x80, 0x01, 0x1F, 0xFC, 0x00];
        let mut two = frame.to_vec();
        two.extend_from_slice(&frame);
        assert_eq!(detect(&two), Some(Kind::Aac));
        assert_eq!(detect(&frame), Some(Kind::Aac));
        // header claims 8 bytes but what follows is not a frame
        let mut bad = frame.to_vec();
        bad.extend_from_slice(b"MZ\x90\x00\x00\x00\x00\x00");
        assert_eq!(detect(&bad), None);
    }

    #[test]
    fn extracts_relationship_parts() {
        let docx = zip_with(&[
            "[Content_Types].xml",
            "word/document.xml",
            "word/_rels/settings.xml.rels",
        ]);
        let rels = ooxml_relationships(&docx);
        assert_eq!(rels, b"<x/>\n");
        assert!(ooxml_relationships(b"not a zip").is_empty());
    }

    #[test]
    fn renamed_program_is_not_media() {
        let mut exe = b"MZ\x90\x00\x03\x00\x00\x00".to_vec();
        exe.extend_from_slice(b"This program cannot be run in DOS mode");
        assert_eq!(detect(&exe), None);
    }
}
