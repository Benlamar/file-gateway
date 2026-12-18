/*
  Office files: Excel workbooks and Word documents (.docx). Uploads are read
  or shown, never run, so macros, embedded objects, ActiveX and links to
  remote templates or other workbooks are never needed.

  Zip part names are stored uncompressed, so rules on part names see them in
  the raw file. Rules on relationship targets run on the decompressed
  *.rels parts the gateway adds for every .xlsx / .docx.
*/

rule XLSX_Macro_Project
{
    meta:
        description = "Office file contains a VBA macro project"
    strings:
        $vba = "vbaProject.bin" nocase
    condition:
        uint32(0) == 0x04034B50 and $vba
}

rule XLSX_Embedded_Object
{
    meta:
        description = "Office file contains embedded OLE objects or ActiveX controls"
    strings:
        $ole = /xl\/embeddings\/[^\x00]{0,64}\.bin/ nocase
        $act = "xl/activeX/" nocase
        $wole = /word\/embeddings\/[^\x00]{0,64}\.bin/ nocase
        $wact = "word/activeX/" nocase
    condition:
        uint32(0) == 0x04034B50 and any of them
}

rule XLSX_External_Link
{
    meta:
        description = "Workbook links to other workbooks / external data"
    strings:
        $ext = "xl/externalLinks/" nocase
        $con = "xl/connections.xml" nocase
    condition:
        uint32(0) == 0x04034B50 and any of them
}

rule XLS_Macro_Project
{
    meta:
        description = "Legacy .xls workbook contains VBA macros"
    strings:
        $vba = "_VBA_PROJECT" wide
        $vba2 = "_VBA_PROJECT"
    condition:
        uint32(0) == 0xE011CFD0 and any of them
}

rule OOXML_Remote_Relationship
{
    meta:
        description = "Office file loads a template, OLE object or frame from the internet"
    strings:
        // Type before TargetMode, and the reverse; both within one element.
        $a = /<Relationship [^>]{0,600}relationships\/(attachedTemplate|oleObject|frame|subDocument)"[^>]{0,600}TargetMode="External"/ nocase
        $b = /<Relationship [^>]{0,600}TargetMode="External"[^>]{0,600}relationships\/(attachedTemplate|oleObject|frame|subDocument)"/ nocase
    condition:
        any of them
}

rule DOCX_Alternate_Format_Chunk
{
    meta:
        description = "Word document embeds an HTML/MHT chunk (altChunk), a known exploit route"
    strings:
        $alt = "relationships/aFChunk" nocase
    condition:
        $alt
}
