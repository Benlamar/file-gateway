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
        }
    }

    /// Accepted when the caller does not list types.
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
    } else if data.len() >= 12 && data.starts_with(b"RIFF") && &data[8..12] == b"WEBP" {
        Some(Kind::Webp)
    } else if data.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        Some(Kind::Xls)
    } else if data.starts_with(b"PK\x03\x04") && is_xlsx(data) {
        Some(Kind::Xlsx)
    } else {
        None
    }
}

/// A zip is an Excel workbook when it has xl/workbook.xml and [Content_Types].xml.
fn is_xlsx(data: &[u8]) -> bool {
    let Ok(zip) = zip::ZipArchive::new(Cursor::new(data)) else {
        return false;
    };
    let mut workbook = false;
    let mut types = false;
    for name in zip.file_names().flatten() {
        match name.to_ascii_lowercase().as_str() {
            "xl/workbook.xml" => workbook = true,
            "[content_types].xml" => types = true,
            _ => {}
        }
    }
    workbook && types
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
