/*
©AngelaMos | 2026
main.go

Command that writes template.docx, the document behind every docx token

The XML of its six parts is in the constants below. HONEY_TRACK_URL marks the
two places for the trigger URL: the target of the image in the footer, and an
INCLUDEPICTURE field, which is meant for Word but untested. After a change to
the XML, main_test.go fails and shows the command that writes the file again.

Connects to:
  generator.go (docx) - embeds the document and fills in the trigger URL
  main_test.go - compares the embedded document with this code
*/

package main

import (
	"archive/zip"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

const (
	contentTypesXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/footer2.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>
</Types>
`

	packageRelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>
`

	documentXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <w:body>
    <w:p><w:r><w:t xml:space="preserve">Internal document - confidential. Do not redistribute.</w:t></w:r></w:p>
    <w:sectPr>
      <w:footerReference w:type="default" r:id="rIdFooter"/>
      <w:pgSz w:w="12240" w:h="15840"/>
      <w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="720" w:footer="720" w:gutter="0"/>
    </w:sectPr>
  </w:body>
</w:document>
`

	documentRelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdFooter" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer2.xml"/>
</Relationships>
`

	footer2XML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">
  <w:p>
    <w:r><w:fldChar w:fldCharType="begin"/></w:r>
    <w:r><w:instrText xml:space="preserve"> INCLUDEPICTURE "HONEY_TRACK_URL" \d \* MERGEFORMAT </w:instrText></w:r>
    <w:r><w:fldChar w:fldCharType="separate"/></w:r>
    <w:r>
      <w:drawing>
        <wp:inline distT="0" distB="0" distL="0" distR="0">
          <wp:extent cx="9525" cy="9525"/>
          <wp:docPr id="1" name="Picture 1"/>
          <a:graphic>
            <a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">
              <pic:pic>
                <pic:nvPicPr><pic:cNvPr id="1" name="Picture 1"/><pic:cNvPicPr/></pic:nvPicPr>
                <pic:blipFill><a:blip r:link="rIdImage"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>
                <pic:spPr>
                  <a:xfrm><a:off x="0" y="0"/><a:ext cx="9525" cy="9525"/></a:xfrm>
                  <a:prstGeom prst="rect"><a:avLst/></a:prstGeom>
                </pic:spPr>
              </pic:pic>
            </a:graphicData>
          </a:graphic>
        </wp:inline>
      </w:drawing>
    </w:r>
    <w:r><w:fldChar w:fldCharType="end"/></w:r>
  </w:p>
</w:ftr>
`

	footer2RelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdImage" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="HONEY_TRACK_URL" TargetMode="External"/>
</Relationships>
`

	pathContentTypes = "[Content_Types].xml"
	pathPackageRels  = "_rels/.rels"
	pathDocument     = "word/document.xml"
	pathDocumentRels = "word/_rels/document.xml.rels"
	pathFooter2      = "word/footer2.xml"
	pathFooter2Rels  = "word/_rels/footer2.xml.rels"

	dirPerm  os.FileMode = 0o755
	filePerm os.FileMode = 0o644
)

type entry struct {
	name string
	body string
}

func entries() []entry {
	return []entry{
		{name: pathContentTypes, body: contentTypesXML},
		{name: pathPackageRels, body: packageRelsXML},
		{name: pathDocument, body: documentXML},
		{name: pathDocumentRels, body: documentRelsXML},
		{name: pathFooter2, body: footer2XML},
		{name: pathFooter2Rels, body: footer2RelsXML},
	}
}

func main() {
	out := flag.String("out", "", "output path for template.docx")
	flag.Parse()

	if *out == "" {
		log.Fatal("usage: builddocxtemplate -out <path>")
	}

	if err := buildTemplate(*out); err != nil {
		log.Fatalf("build docx template: %v", err)
	}

	fmt.Printf("wrote %s\n", *out)
}

func buildTemplate(out string) (err error) {
	cleaned := filepath.Clean(out)
	if mkErr := os.MkdirAll(filepath.Dir(cleaned), dirPerm); mkErr != nil {
		return fmt.Errorf("mkdir parent: %w", mkErr)
	}

	f, oErr := os.OpenFile(
		cleaned,
		os.O_CREATE|os.O_TRUNC|os.O_WRONLY,
		filePerm,
	)
	if oErr != nil {
		return fmt.Errorf("open output: %w", oErr)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close output: %w", cerr)
		}
	}()

	w := zip.NewWriter(f)
	for _, e := range entries() {
		fw, cErr := w.Create(e.name)
		if cErr != nil {
			return fmt.Errorf("create %s: %w", e.name, cErr)
		}
		if _, wErr := fw.Write([]byte(e.body)); wErr != nil {
			return fmt.Errorf("write %s: %w", e.name, wErr)
		}
	}
	if zErr := w.Close(); zErr != nil {
		return fmt.Errorf("close zip writer: %w", zErr)
	}
	return nil
}
