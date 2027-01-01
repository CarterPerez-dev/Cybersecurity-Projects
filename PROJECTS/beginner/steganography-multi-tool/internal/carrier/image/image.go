/*
©AngelaMos | 2026
image.go

LSB image carrier for PNG and 24-bit BMP covers, all converted to the NRGBA pixel layout first

The low bits of red, green and blue hold a length of 32 bits and then the
payload, row by row from the top left. The layout is NRGBA because png.Encode
writes its bytes unchanged. Go's RGBA is multiplied by alpha, and turning that
back would change low bits of translucent pixels. A 32-bit BMP is accepted too.
The stego is always a PNG, without the metadata or color profile of its cover.

Key exports:
  Format - Name of the carrier in the registry
  ErrPaletted, Err16Bit, ErrTooManyPixels and others - Why a file is refused

Connects to:
  carrier.go - has the interface, and the registry that init adds it to
  bitio.go - splits the payload into bits and joins them again
*/

package image

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	stdimage "image"
	"image/color"
	"image/draw"
	"image/png"
	"io"

	"github.com/CarterPerez-dev/crypha/internal/bitio"
	"github.com/CarterPerez-dev/crypha/internal/carrier"
	_ "golang.org/x/image/bmp"
)

const (
	Format = "image"

	formatPNG = "png"
	formatBMP = "bmp"

	bytesPerPixel     = 4
	channelsPerPixel  = 3
	bitsPerByte       = 8
	lengthPrefixBytes = 4
	lengthPrefixBits  = lengthPrefixBytes * bitsPerByte
	maxPixels         = 1 << 28
)

var (
	pngSignature = []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}
	bmpSignature = []byte{'B', 'M'}
)

var (
	ErrEmptyPayload      = errors.New("crypha/image: empty payload")
	ErrUnsupportedFormat = errors.New("crypha/image: cover must be a PNG or 24-bit BMP")
	ErrPaletted          = errors.New("crypha/image: paletted images are not supported, provide a truecolor PNG or 24-bit BMP")
	Err16Bit             = errors.New("crypha/image: 16-bit images are not supported, provide an 8-bit truecolor image")
	ErrTooManyPixels     = errors.New("crypha/image: images over 268 megapixels are not supported")
	ErrPayloadTooLarge   = errors.New("crypha/image: payload exceeds carrier capacity")
	ErrTooSmall          = errors.New("crypha/image: image is too small to contain a payload")
	ErrNoPayload         = errors.New("crypha/image: no crypha payload found")
)

type imageCarrier struct{}

func init() {
	carrier.Register(imageCarrier{})
}

func (imageCarrier) Format() string {
	return Format
}

func (imageCarrier) Hide(cover io.Reader, payload []byte, out io.Writer) error {
	if len(payload) == 0 {
		return ErrEmptyPayload
	}

	src, err := decode(cover)
	if err != nil {
		return err
	}

	dst := toNRGBA(src)
	slots := channelSlots(dst)
	framed := frame(payload)
	needBits := len(framed) * bitsPerByte
	if needBits > slots {
		return fmt.Errorf("%w: need %d bytes, capacity is %d", ErrPayloadTooLarge, len(payload), capacityFromSlots(slots))
	}

	reader := bitio.NewReader(framed)
	for slot := 0; slot < needBits; slot++ {
		bit, rerr := reader.ReadBit()
		if rerr != nil {
			return rerr
		}
		off := pixOffset(slot)
		dst.Pix[off] = (dst.Pix[off] &^ 1) | bit
	}

	return png.Encode(out, dst)
}

func (imageCarrier) Reveal(stego io.Reader) ([]byte, error) {
	src, err := decode(stego)
	if err != nil {
		return nil, err
	}

	img := toNRGBA(src)
	slots := channelSlots(img)
	if slots < lengthPrefixBits {
		return nil, ErrTooSmall
	}

	length := binary.BigEndian.Uint32(readBits(img, 0, lengthPrefixBits))
	maxPayload := capacityFromSlots(slots)
	if length == 0 || uint64(length) > uint64(maxPayload) {
		return nil, ErrNoPayload
	}

	payloadBits := int(length) * bitsPerByte
	return readBits(img, lengthPrefixBits, payloadBits), nil
}

func (imageCarrier) Capacity(cover io.Reader) (int, error) {
	cfg, err := inspect(cover)
	if err != nil {
		return 0, err
	}
	slots := cfg.Width * cfg.Height * channelsPerPixel
	return capacityFromSlots(slots), nil
}

func (imageCarrier) Sniff(stego io.ReadSeeker) bool {
	head := make([]byte, len(pngSignature))
	if _, err := io.ReadFull(stego, head); err != nil {
		return false
	}
	if bytesHavePrefix(head, pngSignature) {
		return true
	}
	return bytesHavePrefix(head, bmpSignature)
}

func decode(r io.Reader) (stdimage.Image, error) {
	var header bytes.Buffer
	if _, err := inspect(io.TeeReader(r, &header)); err != nil {
		return nil, err
	}
	src, _, err := stdimage.Decode(io.MultiReader(&header, r))
	if err != nil {
		return nil, fmt.Errorf("crypha/image: decode image: %w", err)
	}
	return src, nil
}

func inspect(r io.Reader) (stdimage.Config, error) {
	cfg, format, err := stdimage.DecodeConfig(r)
	if err != nil {
		return stdimage.Config{}, fmt.Errorf("crypha/image: decode image header: %w", err)
	}
	if format != formatPNG && format != formatBMP {
		return stdimage.Config{}, ErrUnsupportedFormat
	}
	if err := rejectLossy(cfg.ColorModel); err != nil {
		return stdimage.Config{}, err
	}
	if int64(cfg.Width)*int64(cfg.Height) > maxPixels {
		return stdimage.Config{}, ErrTooManyPixels
	}
	return cfg, nil
}

func rejectLossy(model color.Model) error {
	if _, paletted := model.(color.Palette); paletted {
		return ErrPaletted
	}
	switch model {
	case color.RGBA64Model, color.NRGBA64Model, color.Gray16Model:
		return Err16Bit
	default:
		return nil
	}
}

func toNRGBA(src stdimage.Image) *stdimage.NRGBA {
	if n, ok := src.(*stdimage.NRGBA); ok && n.Rect.Min == (stdimage.Point{}) {
		return n
	}
	b := src.Bounds()
	dst := stdimage.NewNRGBA(stdimage.Rect(0, 0, b.Dx(), b.Dy()))
	draw.Draw(dst, dst.Bounds(), src, b.Min, draw.Src)
	return dst
}

func channelSlots(img *stdimage.NRGBA) int {
	return img.Rect.Dx() * img.Rect.Dy() * channelsPerPixel
}

func capacityFromSlots(slots int) int {
	usable := slots - lengthPrefixBits
	if usable < 0 {
		return 0
	}
	return usable / bitsPerByte
}

func frame(payload []byte) []byte {
	framed := make([]byte, lengthPrefixBytes+len(payload))
	binary.BigEndian.PutUint32(framed, uint32(len(payload)))
	copy(framed[lengthPrefixBytes:], payload)
	return framed
}

func pixOffset(slot int) int {
	return bytesPerPixel*(slot/channelsPerPixel) + (slot % channelsPerPixel)
}

func readBits(img *stdimage.NRGBA, startSlot, count int) []byte {
	writer := bitio.NewWriter()
	for slot := startSlot; slot < startSlot+count; slot++ {
		off := pixOffset(slot)
		writer.WriteBit(img.Pix[off] & 1)
	}
	return writer.Bytes()
}

func bytesHavePrefix(b, prefix []byte) bool {
	if len(b) < len(prefix) {
		return false
	}
	for i := range prefix {
		if b[i] != prefix[i] {
			return false
		}
	}
	return true
}
