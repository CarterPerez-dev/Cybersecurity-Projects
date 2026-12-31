/*
©AngelaMos | 2026
pdf.go

PDF carrier with three techniques: embedded-file attachment, Info-dict metadata keys, and raw append-after-EOF

Hide removes an older payload, whichever technique put it there, and reads the
new one back before it writes the file. Still, an older one can stay in the file
without an error. With attachment, the default, that can happen if another
program did not sort the attachments by the bytes of their names, because pdfcpu
may then fail to remove one and return no error. metadata and append return
ErrNotReadBack in that case, but they miss an attachment if pdfcpu cannot list
the attachments. append also misses attachments and metadata if pdfcpu cannot
open the PDF, and an appended payload if other bytes follow it. Reveal looks for
an attachment, then for metadata, then at the end of the file. pdfcpu crashes on
some legal PDFs, so every call to it goes through guard. No test covers two of
its settings: ConfigPath stops it from writing into the user's config directory,
and Cmd from deleting resources that a page declares but does not use.

Key exports:
  New - Carrier for one technique, the registry has the one for attachments
  Technique, TechniqueAttachment, TechniqueMetadata, TechniqueAppend - The three
  ErrLocked, ErrPayloadTooLarge, ErrNotReadBack and others - Why Hide refuses

Connects to:
  carrier.go - has the interface, and the registry that init adds it to
  engine.go - calls New() with the technique that the user picked
*/

package pdf

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CarterPerez-dev/crypha/internal/carrier"
	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
)

type Technique string

const (
	TechniqueAttachment Technique = "attachment"
	TechniqueMetadata   Technique = "metadata"
	TechniqueAppend     Technique = "append"
)

const (
	Format = "pdf"

	lengthPrefixBytes = 4
	unboundedCapacity = math.MaxInt32

	attachmentID    = "crypha-payload.bin"
	attachmentDesc  = "crypha embedded payload"
	duplicateSuffix = "\x01"
	maxAttachment   = 500 << 20

	metaKeyPrefix = "X-Crypha-Payload-"
	metaCountKey  = "X-Crypha-Payload-Count"
	metaChunkSize = 8192
	maxMetadata   = 20 << 20
)

var (
	pdfSignature = []byte("%PDF-")
	appendMagic  = []byte{0x43, 0x72, 0x79, 0x50}
	probePayload = []byte{0x00}
	epoch        = time.Unix(0, 0)
)

var (
	ErrEmptyPayload      = errors.New("crypha/pdf: empty payload")
	ErrUnsupportedFormat = errors.New("crypha/pdf: cover must be a PDF")
	ErrLocked            = errors.New("crypha/pdf: this PDF needs a password to open, so only the append technique can use it")
	ErrPayloadTooLarge   = errors.New("crypha/pdf: payload is too large for this technique, use append")
	ErrNotReadBack       = errors.New("crypha/pdf: a payload hidden in this PDF could not be read back, use another technique or cover")
	ErrNoPayload         = errors.New("crypha/pdf: no crypha payload found")
)

type pdfCarrier struct {
	technique Technique
}

func init() {
	model.ConfigPath = "disable"
	carrier.Register(pdfCarrier{technique: TechniqueAttachment})
}

func New(t Technique) carrier.Carrier {
	return pdfCarrier{technique: t}
}

func (pdfCarrier) Format() string {
	return Format
}

func (c pdfCarrier) Hide(cover io.Reader, payload []byte, out io.Writer) error {
	if len(payload) == 0 {
		return ErrEmptyPayload
	}
	if room := c.room(); room != unboundedCapacity && len(payload) > room {
		return fmt.Errorf("%w: need %d bytes, capacity is %d", ErrPayloadTooLarge, len(payload), room)
	}

	data, err := io.ReadAll(cover)
	if err != nil {
		return fmt.Errorf("crypha/pdf: read cover: %w", err)
	}
	if !isPDF(data) {
		return ErrUnsupportedFormat
	}
	data = trimAppended(data)

	var stego bytes.Buffer
	switch c.technique {
	case TechniqueMetadata:
		err = hideMetadata(data, payload, &stego)
	case TechniqueAppend:
		if data, err = rewriteWithoutPayload(data); err == nil {
			err = hideAppend(data, payload, &stego)
		}
	default:
		err = hideAttachment(data, payload, &stego)
	}
	if err != nil {
		return err
	}

	if found, err := reveal(stego.Bytes()); err != nil || !bytes.Equal(found, payload) {
		return ErrNotReadBack
	}
	_, err = out.Write(stego.Bytes())
	return err
}

func (pdfCarrier) Reveal(stego io.Reader) ([]byte, error) {
	data, err := io.ReadAll(stego)
	if err != nil {
		return nil, fmt.Errorf("crypha/pdf: read stego: %w", err)
	}
	if !isPDF(data) {
		return nil, ErrUnsupportedFormat
	}
	return reveal(data)
}

func reveal(data []byte) ([]byte, error) {
	ctx := context.Background()
	if doc, err := openPDF(ctx, data); err == nil {
		if payload, ok := revealAttachment(ctx, doc); ok && len(payload) > 0 {
			return payload, nil
		}
		if payload, ok := revealMetadata(doc); ok && len(payload) > 0 {
			return payload, nil
		}
	}
	if payload, ok := revealAppend(data); ok && len(payload) > 0 {
		return payload, nil
	}
	return nil, ErrNoPayload
}

func (c pdfCarrier) Capacity(cover io.Reader) (int, error) {
	if err := c.Hide(cover, probePayload, io.Discard); err != nil {
		return 0, err
	}
	return c.room(), nil
}

func (c pdfCarrier) room() int {
	switch c.technique {
	case TechniqueMetadata:
		return maxMetadata
	case TechniqueAppend:
		return unboundedCapacity
	default:
		return maxAttachment
	}
}

func (pdfCarrier) Sniff(stego io.ReadSeeker) bool {
	head := make([]byte, len(pdfSignature))
	if _, err := io.ReadFull(stego, head); err != nil {
		return false
	}
	return bytes.Equal(head, pdfSignature)
}

func guard(step string, call func() error) (err error) {
	defer func() {
		if cause := recover(); cause != nil {
			err = fmt.Errorf("crypha/pdf: %s: the PDF library crashed on this file: %v", step, cause)
		}
	}()
	if err := call(); err != nil {
		return fmt.Errorf("crypha/pdf: %s: %w", step, err)
	}
	return nil
}

func openPDF(ctx context.Context, data []byte) (*model.Context, error) {
	var doc *model.Context
	err := guard("read pdf", func() (err error) {
		conf := newConfig()
		conf.Cmd = model.ADDATTACHMENTS
		doc, err = api.ReadAndValidate(ctx, bytes.NewReader(data), conf)
		return err
	})
	if errors.Is(err, pdfcpu.ErrWrongPassword) {
		return nil, ErrLocked
	}
	if err != nil {
		return nil, err
	}
	if doc.MaxObjNr >= doc.Limits.MaxObjectCount {
		return nil, fmt.Errorf("crypha/pdf: read pdf: object number %d is over the limit of %d", doc.MaxObjNr, doc.Limits.MaxObjectCount)
	}
	return doc, nil
}

func rewritePDF(ctx context.Context, doc *model.Context, out io.Writer, change func() error) error {
	if err := guard("prepare pdf", func() error { return api.OptimizeContext(ctx, doc) }); err != nil {
		return err
	}
	if err := guard("add payload", change); err != nil {
		return err
	}
	return guard("write pdf", func() error { return api.WriteContext(ctx, doc, out) })
}

func trimAppended(cover []byte) []byte {
	for {
		payload, ok := revealAppend(cover)
		if !ok {
			return cover
		}
		cover = cover[:len(cover)-len(appendMagic)-len(payload)-lengthPrefixBytes]
	}
}

func rewriteWithoutPayload(cover []byte) ([]byte, error) {
	ctx := context.Background()
	doc, err := openPDF(ctx, cover)
	if err != nil {
		return cover, nil
	}
	removed, err := removePayload(ctx, doc)
	if err != nil {
		return nil, err
	}
	if !removed {
		return cover, nil
	}
	var rewritten bytes.Buffer
	if err := rewritePDF(ctx, doc, &rewritten, func() error { return nil }); err != nil {
		return nil, err
	}
	return rewritten.Bytes(), nil
}

func listAttachments(ctx context.Context, doc *model.Context) (attachments []model.Attachment, err error) {
	err = guard("read the existing attachments", func() (err error) {
		attachments, err = doc.ListAttachments(ctx)
		return err
	})
	return attachments, err
}

func removePayload(ctx context.Context, doc *model.Context) (removed bool, err error) {
	attachments, _ := listAttachments(ctx, doc)
	var ids, keys []string
	for _, att := range attachments {
		if isPayload(att) {
			ids = append(ids, att.ID)
		}
	}
	for key := range doc.Properties {
		if strings.HasPrefix(key, metaKeyPrefix) {
			keys = append(keys, key)
		}
	}

	err = guard("remove the previous payload", func() error {
		if len(ids) > 0 {
			if _, err := doc.RemoveAttachments(ctx, ids); err != nil {
				return err
			}
		}
		if len(keys) > 0 {
			if _, err := pdfcpu.PropertiesRemove(ctx, doc, keys); err != nil {
				return err
			}
		}
		return nil
	})
	return len(ids)+len(keys) > 0, err
}

func isPayload(att model.Attachment) bool {
	return strings.TrimRight(att.ID, duplicateSuffix) == attachmentID ||
		strings.TrimRight(att.FileName, duplicateSuffix) == attachmentID
}

func hideAttachment(cover, payload []byte, out io.Writer) error {
	ctx := context.Background()
	doc, err := openPDF(ctx, cover)
	if err != nil {
		return err
	}
	if _, err := listAttachments(ctx, doc); err != nil {
		return err
	}
	if _, err := removePayload(ctx, doc); err != nil {
		return err
	}
	att := model.Attachment{
		Reader:   bytes.NewReader(payload),
		ID:       attachmentID,
		FileName: attachmentID,
		Desc:     attachmentDesc,
		ModTime:  &epoch,
	}
	return rewritePDF(ctx, doc, out, func() error {
		return doc.AddAttachment(ctx, att, false)
	})
}

func revealAttachment(ctx context.Context, doc *model.Context) ([]byte, bool) {
	attachments, err := listAttachments(ctx, doc)
	if err != nil {
		return nil, false
	}
	for _, att := range slices.Backward(attachments) {
		if !isPayload(att) {
			continue
		}
		var payload []byte
		err := guard("extract payload", func() error {
			found, err := doc.ExtractAttachment(ctx, att)
			if err != nil || found == nil {
				return err
			}
			payload, err = io.ReadAll(found)
			return err
		})
		return payload, err == nil
	}
	return nil, false
}

func hideMetadata(cover, payload []byte, out io.Writer) error {
	ctx := context.Background()
	doc, err := openPDF(ctx, cover)
	if err != nil {
		return err
	}
	if _, err := removePayload(ctx, doc); err != nil {
		return err
	}

	encoded := base64.RawURLEncoding.EncodeToString(payload)
	props := map[string]string{}
	count := 0
	for offset := 0; offset < len(encoded); offset += metaChunkSize {
		end := offset + metaChunkSize
		if end > len(encoded) {
			end = len(encoded)
		}
		props[metaKeyPrefix+strconv.Itoa(count)] = encoded[offset:end]
		count++
	}
	props[metaCountKey] = strconv.Itoa(count)

	return rewritePDF(ctx, doc, out, func() error {
		return pdfcpu.PropertiesAdd(ctx, doc, props)
	})
}

func revealMetadata(doc *model.Context) ([]byte, bool) {
	props := doc.Properties
	countStr, ok := props[metaCountKey]
	if !ok {
		return nil, false
	}
	count, err := strconv.Atoi(countStr)
	if err != nil || count <= 0 {
		return nil, false
	}

	var encoded bytes.Buffer
	for i := 0; i < count; i++ {
		chunk, ok := props[metaKeyPrefix+strconv.Itoa(i)]
		if !ok {
			return nil, false
		}
		encoded.WriteString(chunk)
	}

	payload, err := base64.RawURLEncoding.DecodeString(encoded.String())
	if err != nil {
		return nil, false
	}
	return payload, true
}

func hideAppend(cover, payload []byte, out io.Writer) error {
	if _, err := out.Write(cover); err != nil {
		return err
	}
	if _, err := out.Write(appendMagic); err != nil {
		return err
	}
	if _, err := out.Write(payload); err != nil {
		return err
	}
	var lenField [lengthPrefixBytes]byte
	binary.BigEndian.PutUint32(lenField[:], uint32(len(payload)))
	_, err := out.Write(lenField[:])
	return err
}

func revealAppend(stego []byte) ([]byte, bool) {
	trailer := len(appendMagic) + lengthPrefixBytes
	if len(stego) < trailer {
		return nil, false
	}
	payloadLen := binary.BigEndian.Uint32(stego[len(stego)-lengthPrefixBytes:])
	if uint64(len(appendMagic))+uint64(payloadLen)+uint64(lengthPrefixBytes) > uint64(len(stego)) {
		return nil, false
	}
	magicStart := len(stego) - lengthPrefixBytes - int(payloadLen) - len(appendMagic)
	if !bytes.Equal(stego[magicStart:magicStart+len(appendMagic)], appendMagic) {
		return nil, false
	}
	payloadStart := magicStart + len(appendMagic)
	return stego[payloadStart : payloadStart+int(payloadLen)], true
}

func newConfig() *model.Configuration {
	conf := model.NewDefaultConfiguration()
	conf.ValidationMode = model.ValidationRelaxed
	return conf
}

func isPDF(data []byte) bool {
	return bytes.HasPrefix(data, pdfSignature)
}
