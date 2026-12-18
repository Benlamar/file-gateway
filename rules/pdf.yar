/*
  PDF names that ordinary business documents (forms, reports, scanned
  paperwork) never need. These are a second net: the gateway's structure
  check already reports these features from the PDF's real objects. Matching here is case-sensitive (PDF names
  are) and limited to long names, so random bytes in images do not match.
  #xx escapes (/J#61vaScript == /JavaScript) are accepted, upper or lower hex.
*/

rule PDF_JavaScript_Name
{
    meta:
        description = "PDF contains the name /JavaScript"
    strings:
        $js = /\/(J|#4[aA])(a|#61)(v|#76)(a|#61)(S|#53)(c|#63)(r|#72)(i|#69)(p|#70)(t|#74)/
    condition:
        uint32(0) == 0x46445025 and $js
}

rule PDF_Launch_Name
{
    meta:
        description = "PDF contains a /Launch action"
    strings:
        $l = /\/(L|#4[cC])(a|#61)(u|#75)(n|#6[eE])(c|#63)(h|#68)[\s\/(<\[>]/
    condition:
        uint32(0) == 0x46445025 and $l
}

rule PDF_EmbeddedFile_Name
{
    meta:
        description = "PDF contains an /EmbeddedFile"
    strings:
        $ef = /\/(E|#45)(m|#6[dD])(b|#62)(e|#65)(d|#64)(d|#64)(e|#65)(d|#64)(F|#46)(i|#69)(l|#6[cC])(e|#65)/
    condition:
        uint32(0) == 0x46445025 and $ef
}

rule PDF_RichMedia_Name
{
    meta:
        description = "PDF contains /RichMedia content"
    strings:
        $rm = /\/(R|#52)(i|#69)(c|#63)(h|#68)(M|#4[dD])(e|#65)(d|#64)(i|#69)(a|#61)/
    condition:
        uint32(0) == 0x46445025 and $rm
}
