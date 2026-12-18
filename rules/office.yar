/*
  Excel workbooks (spec / rulebook uploads). The app only reads cell values,
  so macros, embedded objects and links to other workbooks are never needed.
*/

rule XLSX_Macro_Project
{
    meta:
        description = "Workbook contains a VBA macro project"
    strings:
        $vba = "vbaProject.bin" nocase
    condition:
        uint32(0) == 0x04034B50 and $vba
}

rule XLSX_Embedded_Object
{
    meta:
        description = "Workbook contains embedded OLE objects"
    strings:
        $ole = /xl\/embeddings\/[^\x00]{0,64}\.bin/ nocase
        $act = "xl/activeX/" nocase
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
