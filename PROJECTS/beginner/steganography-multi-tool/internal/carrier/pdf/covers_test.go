/*
©AngelaMos | 2026
covers_test.go

Tests for covers that already carry a payload, carry someone else's data, or cannot be opened

fileHolds searches a whole PDF for a payload, compressed streams included. The
attachments in these covers are sorted by name. With unsorted ones, Hide can
leave an older payload in the file, and no test checks that.

Tests:
  Hide replaces older payloads, one or several, whichever technique hid them
  Attachments and metadata of other people stay in the file
  Appending to a cover without a payload changes none of its bytes
  If the attachments cannot be listed, the other two techniques still work
  Capacity and Hide accept the same covers

Connects to:
  pdf.go - the code under test
  pdf_test.go - has minimalPDF(), hideWith(), opened() and metaStego()
  limits_test.go - uses withAttachments() and attachmentNames() as well
*/

package pdf

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"io"
	"maps"
	"slices"
	"testing"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
)

const aesKeyBits = 256

func fileHolds(file, payload []byte) bool {
	const byteOrderMark = 2
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	texts := [][]byte{file}
	for rest, found := file, true; found; {
		_, rest, found = bytes.Cut(rest, []byte("stream"))
		if r, err := zlib.NewReader(bytes.NewReader(bytes.TrimLeft(rest, "\r\n"))); err == nil {
			inflated, _ := io.ReadAll(r)
			texts = append(texts, inflated)
		}
	}
	return slices.ContainsFunc(texts, func(text []byte) bool {
		return bytes.Contains(text, payload) ||
			bytes.Contains(text, []byte(types.EncodeUTF16String(encoded))[byteOrderMark:])
	})
}

func withAttachments(t *testing.T, cover []byte, name string, contents ...string) []byte {
	t.Helper()
	conf := newConfig()
	doc, err := api.ReadValidateAndOptimize(t.Context(), bytes.NewReader(cover), conf, nil)
	if err != nil {
		t.Fatalf("read pdf: %v", err)
	}
	for _, content := range contents {
		att := model.Attachment{Reader: bytes.NewReader([]byte(content)), ID: name, FileName: name, ModTime: &epoch}
		if err := doc.AddAttachment(t.Context(), att, false); err != nil {
			t.Fatalf("attach %q: %v", name, err)
		}
	}
	var buf bytes.Buffer
	if err := api.Write(t.Context(), doc, &buf, conf); err != nil {
		t.Fatalf("write pdf: %v", err)
	}
	return buf.Bytes()
}

func attachmentNames(t *testing.T, file []byte) []string {
	t.Helper()
	attachments, err := api.Attachments(t.Context(), bytes.NewReader(file), newConfig())
	if err != nil {
		t.Fatalf("list attachments: %v", err)
	}
	var names []string
	for _, att := range attachments {
		names = append(names, att.FileName)
	}
	return names
}

func lockedPDF(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	conf := model.NewAESConfiguration("user password", "owner password", aesKeyBits)
	if err := api.Encrypt(t.Context(), bytes.NewReader(minimalPDF(t)), &buf, conf); err != nil {
		t.Fatalf("encrypt pdf: %v", err)
	}
	return buf.Bytes()
}

func unlistablePDF(t *testing.T) []byte {
	t.Helper()
	doc := opened(t, withAttachments(t, minimalPDF(t), "invoice.csv", "1,2,3"))
	dropStream := func(xref *model.XRefTable, _ string, value *types.Object) error {
		spec, err := xref.DereferenceDict(*value)
		if err == nil {
			delete(spec.DictEntry("EF"), "F")
		}
		return err
	}
	if err := doc.Names["EmbeddedFiles"].Process(t.Context(), doc.XRefTable, dropStream); err != nil {
		t.Fatalf("damage the attachment: %v", err)
	}
	var buf bytes.Buffer
	if err := api.WriteContext(t.Context(), doc, &buf); err != nil {
		t.Fatalf("write pdf: %v", err)
	}
	return buf.Bytes()
}

func TestUnlistableAttachmentsOnlyBlockTheAttachmentTechnique(t *testing.T) {
	cover := unlistablePDF(t)
	if err := New(TechniqueAttachment).Hide(bytes.NewReader(cover), []byte("x"), io.Discard); err == nil {
		t.Error("Hide attached a payload that Reveal cannot list")
	}
	for _, tech := range []Technique{TechniqueMetadata, TechniqueAppend} {
		stego := hideWith(t, tech, hideWith(t, tech, cover, []byte("first")), []byte("second"))
		if got, err := New(tech).Reveal(bytes.NewReader(stego)); err != nil || string(got) != "second" {
			t.Errorf("%s: Reveal = %q, %v, want %q", tech, got, err, "second")
		}
	}
}

func TestHidingAgainReplacesThePayload(t *testing.T) {
	cover := minimalPDF(t)
	older, newer := []byte("the older payload"), []byte("the newer payload")
	for _, first := range allTechniques {
		for _, second := range allTechniques {
			t.Run(string(first)+" then "+string(second), func(t *testing.T) {
				stego := hideWith(t, first, cover, older)
				if !fileHolds(stego, older) {
					t.Fatal("the search for a payload in the file does not find the one just hidden")
				}
				stego = hideWith(t, second, stego, newer)
				if got, err := New(second).Reveal(bytes.NewReader(stego)); err != nil || !bytes.Equal(got, newer) {
					t.Errorf("Reveal = %q, %v, want %q", got, err, newer)
				}
				if fileHolds(stego, older) {
					t.Error("the replaced payload is still in the file")
				}
			})
		}
	}
}

func TestStackedPayloadsAreAllReplaced(t *testing.T) {
	stacked := withAttachments(t, minimalPDF(t), attachmentID, "one", "two", "three", "four", "five")
	for _, payload := range []string{"six", "seven", "eight"} {
		var buf bytes.Buffer
		if err := hideAppend(stacked, []byte(payload), &buf); err != nil {
			t.Fatalf("append %q: %v", payload, err)
		}
		stacked = buf.Bytes()
	}
	for _, tech := range allTechniques {
		t.Run(string(tech), func(t *testing.T) {
			stego := hideWith(t, tech, stacked, []byte("the only one"))
			if got, err := New(tech).Reveal(bytes.NewReader(stego)); err != nil || string(got) != "the only one" {
				t.Errorf("Reveal = %q, %v", got, err)
			}
			var want []string
			if tech == TechniqueAttachment {
				want = []string{attachmentID}
			}
			if got := attachmentNames(t, stego); !slices.Equal(got, want) {
				t.Errorf("attachments = %q, want %q", got, want)
			}
			trailer, wantTrailer := bytes.Count(stego, appendMagic), 0
			if tech == TechniqueAppend {
				wantTrailer = 1
			}
			if trailer != wantTrailer {
				t.Errorf("%d appended payloads in the file, want %d", trailer, wantTrailer)
			}
		})
	}
}

func TestNewestStackedAttachmentIsRevealed(t *testing.T) {
	stacked := withAttachments(t, minimalPDF(t), attachmentID, "one", "two", "three", "four", "five")
	if got, err := New(TechniqueAttachment).Reveal(bytes.NewReader(stacked)); err != nil || string(got) != "five" {
		t.Fatalf("Reveal = %q, %v, want the attachment added last", got, err)
	}
}

func TestForeignDataSurvives(t *testing.T) {
	foreign := map[string]string{"Department": "accounting"}
	cover := metaStego(t, withAttachments(t, minimalPDF(t), "invoice.csv", "1,2,3"), foreign)
	for _, tech := range allTechniques {
		t.Run(string(tech), func(t *testing.T) {
			stego := cover
			for _, payload := range []string{"first", "second"} {
				stego = hideWith(t, tech, stego, []byte(payload))
			}
			if got := attachmentNames(t, stego); !slices.Contains(got, "invoice.csv") {
				t.Errorf("attachments = %q, the cover's own invoice.csv is gone", got)
			}
			props, err := api.Properties(t.Context(), bytes.NewReader(stego), newConfig())
			if err != nil {
				t.Fatalf("read properties: %v", err)
			}
			maps.DeleteFunc(props, func(key, _ string) bool { return foreign[key] == "" })
			if !maps.Equal(props, foreign) {
				t.Errorf("properties = %v, want %v", props, foreign)
			}
		})
	}
}

func TestAppendLeavesTheCoverUntouched(t *testing.T) {
	covers := map[string][]byte{
		"plain pdf":         minimalPDF(t),
		"locked pdf":        lockedPDF(t),
		"unparseable pdf":   []byte("%PDF-1.7\nno objects\n%%EOF\n"),
		"foreign additions": metaStego(t, withAttachments(t, minimalPDF(t), "a.txt", "a"), map[string]string{"Owner": "me"}),
	}
	for name, cover := range covers {
		t.Run(name, func(t *testing.T) {
			stego := cover
			for _, payload := range []string{"first", "second"} {
				stego = hideWith(t, TechniqueAppend, stego, []byte(payload))
			}
			frame := slices.Concat(appendMagic, []byte("second"), []byte{0, 0, 0, byte(len("second"))})
			if !bytes.Equal(stego, slices.Concat(cover, frame)) {
				t.Fatalf("the stego PDF is %d bytes, want the %d-byte cover followed by one %d-byte frame", len(stego), len(cover), len(frame))
			}
		})
	}
}

func TestCapacityAgreesWithHide(t *testing.T) {
	covers := map[string][]byte{
		"plain pdf":       minimalPDF(t),
		"locked pdf":      lockedPDF(t),
		"unparseable pdf": []byte("%PDF-1.7\nno objects\n%%EOF\n"),
	}
	for name, cover := range covers {
		for _, tech := range allTechniques {
			t.Run(name+"/"+string(tech), func(t *testing.T) {
				hideErr := New(tech).Hide(bytes.NewReader(cover), []byte("x"), io.Discard)
				n, capErr := New(tech).Capacity(bytes.NewReader(cover))
				if (hideErr == nil) != (capErr == nil) {
					t.Fatalf("Capacity = %d, %v but Hide = %v", n, capErr, hideErr)
				}
				if name == "locked pdf" && tech != TechniqueAppend && capErr != ErrLocked {
					t.Fatalf("Capacity = %v, want ErrLocked", capErr)
				}
			})
		}
	}
}
