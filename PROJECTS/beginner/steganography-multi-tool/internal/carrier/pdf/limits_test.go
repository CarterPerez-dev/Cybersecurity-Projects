/*
©AngelaMos | 2026
limits_test.go

Tests for covers that crash or overload the PDF library, and for payloads its reader would not give back

The damaged PDFs are written object by object, because pdfcpu would not create
them. allocatedBy measures how much memory a call asks for.

Tests:
  A cover that crashes pdfcpu or claims huge object numbers is refused cheaply
  Appending works with such a cover all the same
  Hide writes nothing if the result would not give the payload back
  Reveal does not unpack other attachments, so their data may be damaged or huge
  Attachments and metadata have limits, and append takes more than metadata

Connects to:
  pdf.go - the code under test
  pdf_test.go, covers_test.go - have the helpers for ordinary covers
*/

package pdf

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const (
	catalog         = "<< /Type /Catalog /Pages 2 0 R >>"
	pageTree        = "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"
	page            = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>"
	allocationLimit = 16 << 20
)

func numberedObjects(objects ...string) (file []byte, offsets []int) {
	file = []byte("%PDF-1.7\n")
	for i, object := range objects {
		offsets = append(offsets, len(file))
		file = fmt.Appendf(file, "%d 0 obj\n%s\nendobj\n", i+1, object)
	}
	return file, offsets
}

func pdfWithXRefTable(trailer string, objects ...string) []byte {
	file, offsets := numberedObjects(objects...)
	start := len(file)
	file = fmt.Appendf(file, "xref\n0 %d\n0000000000 65535 f \n", len(objects)+1)
	for _, offset := range offsets {
		file = fmt.Appendf(file, "%010d 00000 n \n", offset)
	}
	return fmt.Appendf(file, "trailer\n<< /Size %d /Root 1 0 R %s >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, trailer, start)
}

func pdfWithObjectZeroCompressed() []byte {
	const inUse, compressed = 1, 2
	file, offsets := numberedObjects(catalog, pageTree, page)
	start := len(file)
	entries := []byte{compressed, 0, 1, 0, 0}
	for _, offset := range append(offsets, start) {
		entries = append(entries, inUse, byte(offset>>8), byte(offset), 0, 0)
	}
	file = fmt.Appendf(file, "4 0 obj\n<< /Type /XRef /Size 5 /Root 1 0 R /W [1 2 2] /Length %d >>\nstream\n%s\nendstream\nendobj\n", len(entries), entries)
	return fmt.Appendf(file, "startxref\n%d\n%%%%EOF\n", start)
}

func pdfWithObjectNumber(number uint64) []byte {
	file, _ := numberedObjects(catalog, pageTree, page)
	return fmt.Appendf(file, "%d 0 obj\n<< /Producer (x) >>\nendobj\ntrailer\n<< /Root 1 0 R /Size 5 >>\nstartxref\n0\n%%%%EOF\n", number)
}

func pdfWithForeignAttachment(stream string) []byte {
	return pdfWithXRefTable("",
		"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(invoice.csv) 4 0 R] >> >> >>",
		pageTree, page,
		"<< /Type /Filespec /F (invoice.csv) /UF (invoice.csv) /EF << /F 5 0 R >> >>",
		fmt.Sprintf("<< /Type /EmbeddedFile /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream", len(stream), stream),
	)
}

func allocatedBy(call func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	call()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func TestCoversTheLibraryCannotProcessAreRefused(t *testing.T) {
	covers := map[string][]byte{
		"info entry without an object": pdfWithXRefTable("/Info 4 0 R", catalog, pageTree, page, "<< /Producer (scanner) /Department 9 0 R >>"),
		"object zero is compressed":    pdfWithObjectZeroCompressed(),
		"object number 99999999":       pdfWithObjectNumber(99_999_999),
		"highest object number":        pdfWithObjectNumber(math.MaxInt64),
	}
	for name, cover := range covers {
		t.Run(name, func(t *testing.T) {
			spent := allocatedBy(func() {
				if _, err := New(TechniqueAttachment).Reveal(bytes.NewReader(cover)); err != ErrNoPayload {
					t.Errorf("Reveal = %v, want ErrNoPayload", err)
				}
				for _, tech := range []Technique{TechniqueAttachment, TechniqueMetadata} {
					if err := New(tech).Hide(bytes.NewReader(cover), []byte("x"), io.Discard); err == nil {
						t.Errorf("Hide with %s accepted the cover", tech)
					}
					if n, err := New(tech).Capacity(bytes.NewReader(cover)); err == nil {
						t.Errorf("Capacity with %s = %d, although Hide refuses the cover", tech, n)
					}
				}
				stego := hideWith(t, TechniqueAppend, cover, []byte("secret"))
				if !bytes.HasPrefix(stego, cover) {
					t.Error("appending changed the cover")
				}
				if got, err := New(TechniqueAppend).Reveal(bytes.NewReader(stego)); err != nil || string(got) != "secret" {
					t.Errorf("Reveal of the appended payload = %q, %v", got, err)
				}
			})
			if spent > allocationLimit {
				t.Errorf("allocated %d MiB for a %d-byte cover", spent>>20, len(cover))
			}
		})
	}
}

func TestHideRefusesACoverThatWouldNotGiveThePayloadBack(t *testing.T) {
	file, _ := numberedObjects(catalog, "<< /Type /Pages /Kids [2000000000 0 R] /Count 1 >>")
	cover := fmt.Appendf(file, "trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n0\n%%%%EOF\n")
	for _, tech := range []Technique{TechniqueAttachment, TechniqueMetadata} {
		var stego bytes.Buffer
		if err := New(tech).Hide(bytes.NewReader(cover), []byte("secret"), &stego); err != ErrNotReadBack || stego.Len() > 0 {
			t.Errorf("%s: Hide = %v with %d bytes written, want ErrNotReadBack and no output", tech, err, stego.Len())
		}
		if n, err := New(tech).Capacity(bytes.NewReader(cover)); err != ErrNotReadBack {
			t.Errorf("%s: Capacity = %d, %v, want ErrNotReadBack", tech, n, err)
		}
	}
	if got, err := New(TechniqueAppend).Reveal(bytes.NewReader(hideWith(t, TechniqueAppend, cover, []byte("secret")))); err != nil || string(got) != "secret" {
		t.Errorf("Reveal of the appended payload = %q, %v", got, err)
	}
}

func TestDamagedForeignAttachmentDoesNotHideThePayload(t *testing.T) {
	cover := pdfWithForeignAttachment("plain text, not deflate")
	for _, tech := range allTechniques {
		stego := hideWith(t, tech, cover, []byte("secret"))
		if got, err := New(tech).Reveal(bytes.NewReader(stego)); err != nil || string(got) != "secret" {
			t.Errorf("%s: Reveal = %q, %v, want the payload that Hide reported as stored", tech, got, err)
		}
		if got := attachmentNames(t, stego); !slices.Contains(got, "invoice.csv") {
			t.Errorf("%s: attachments = %q, the cover's own file is gone", tech, got)
		}
	}
}

func TestRevealUnpacksOnlyItsOwnAttachment(t *testing.T) {
	const foreignBytes = 64 << 20
	cover := withAttachments(t, minimalPDF(t), "zeros.bin", strings.Repeat("\x00", foreignBytes))
	for _, tech := range allTechniques {
		stego := hideWith(t, tech, cover, []byte("secret"))
		spent := allocatedBy(func() {
			if got, err := New(tech).Reveal(bytes.NewReader(stego)); err != nil || string(got) != "secret" {
				t.Errorf("%s: Reveal = %q, %v", tech, got, err)
			}
		})
		if spent > allocationLimit {
			t.Errorf("%s: Reveal allocated %d MiB for a %d-byte file", tech, spent>>20, len(stego))
		}
	}
}

func TestPayloadsTheReaderWouldRefuseAreRefusedByHide(t *testing.T) {
	for tech, limit := range map[Technique]int{TechniqueAttachment: maxAttachment, TechniqueMetadata: maxMetadata} {
		err := New(tech).Hide(bytes.NewReader(minimalPDF(t)), make([]byte, limit+1), io.Discard)
		if !errors.Is(err, ErrPayloadTooLarge) || !strings.Contains(err.Error(), string(TechniqueAppend)) {
			t.Errorf("%s: Hide one byte over the limit = %v, want ErrPayloadTooLarge with a hint at append", tech, err)
		}
	}
}

func TestAttachmentLimitStaysBelowThoseOfTheReader(t *testing.T) {
	limits := newConfig().Limits
	if reader := min(limits.MaxStreamBytes, limits.MaxDecodeBytes); maxAttachment >= reader {
		t.Errorf("attachments may take %d bytes, but the PDF library reads less than %d back", maxAttachment, reader)
	}
}

func TestLargestMetadataPayloadIsReadBackByHide(t *testing.T) {
	if err := New(TechniqueMetadata).Hide(bytes.NewReader(minimalPDF(t)), pseudoBytes(maxMetadata, 5), io.Discard); err != nil {
		t.Fatalf("Hide of the %d bytes that Capacity promises = %v", maxMetadata, err)
	}
}

func TestAppendTakesWhatTheOtherTechniquesRefuse(t *testing.T) {
	secret := pseudoBytes(maxMetadata+1, 6)
	stego := hideWith(t, TechniqueAppend, minimalPDF(t), secret)
	if got, err := New(TechniqueAppend).Reveal(bytes.NewReader(stego)); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Reveal = %d bytes, %v, want the %d that were hidden", len(got), err, len(secret))
	}
}
