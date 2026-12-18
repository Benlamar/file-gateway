/*
  Files disguised as something else: an image or PDF with a program, a web
  page or a script hidden inside it.
*/

rule Embedded_Windows_Executable
{
    meta:
        description = "Contains a Windows program (PE)"
    strings:
        $dos_stub = "This program cannot be run in DOS mode"
    condition:
        $dos_stub
}

rule Image_With_Script
{
    meta:
        description = "Image file containing script or HTML"
    strings:
        $script = "<script" nocase
        $php    = "<?php" nocase
        $iframe = "<iframe" nocase
        $svgjs  = "javascript:" nocase
    condition:
        (
            uint32be(0) == 0x89504E47 or          // PNG
            uint16be(0) == 0xFFD8 or              // JPEG
            uint32(0) == 0x002A4949 or uint32(0) == 0x2A004D4D or   // TIFF
            (uint32(0) == 0x46464952 and uint32(8) == 0x50424557)    // WEBP
        ) and any of them
}

rule Image_With_Hidden_PDF_Or_Archive
{
    meta:
        description = "Image file with a PDF or ZIP archive hidden inside"
    strings:
        $pdf = "%PDF-"
        $zip = { 50 4B 03 04 14 00 }
    condition:
        (
            uint32be(0) == 0x89504E47 or
            uint16be(0) == 0xFFD8 or
            uint32(0) == 0x002A4949 or uint32(0) == 0x2A004D4D
        ) and any of them
}
