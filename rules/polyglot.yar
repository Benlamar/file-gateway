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
            uint32be(0) == 0x47494638 or          // GIF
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
            uint32be(0) == 0x47494638 or
            uint16be(0) == 0xFFD8 or
            uint32(0) == 0x002A4949 or uint32(0) == 0x2A004D4D
        ) and any of them
}

rule Media_With_Hidden_Document_Or_Program
{
    meta:
        description = "Audio or video file with a PDF, ZIP archive or program hidden inside"
    strings:
        $pdf = "%PDF-1."
        $zip = { 50 4B 03 04 14 00 }
        $elf = { 7F 45 4C 46 02 01 01 }
        $sh  = "#!/bin/sh"
        $ps  = "powershell -" nocase
    condition:
        (
            (uint32(0) == 0x46464952 and uint32(8) == 0x45564157) or   // WAV
            uint32be(0) == 0x4F676753 or                                // Ogg
            uint32be(0) == 0x1A45DFA3 or                                // WebM
            uint32be(4) == 0x66747970 or                                // MP4 / M4A / MOV
            (uint32be(0) & 0xFFFFFF00) == 0x49443300                    // MP3 with ID3
        ) and any of them
}
