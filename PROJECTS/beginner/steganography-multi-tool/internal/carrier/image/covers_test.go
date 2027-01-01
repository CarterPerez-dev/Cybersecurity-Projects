/*
©AngelaMos | 2026
covers_test.go

Tests that Hide, Reveal, and Capacity agree on which images they accept, and that every output is a PNG

pngClaiming and bmpClaiming make the huge covers. They write any width and
height into a header, and no pixels behind it.

Tests:
  A kind of image that is refused gets the same error from all three
  268 megapixels still have a capacity, and one row more is refused
  The stego of a PNG and of a BMP is in the format that the catalog names

Connects to:
  image.go - the code under test
  image_test.go - draws and encodes the small covers
  cli.go - FormatDetails is the catalog
*/

package image

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"hash/crc32"
	stdimage "image"
	"image/color"
	"image/color/palette"
	"slices"
	"testing"

	"github.com/CarterPerez-dev/crypha/internal/config"
)

func pngChunk(kind string, body []byte) []byte {
	chunk := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
	chunk = append(chunk, kind...)
	chunk = append(chunk, body...)
	return binary.BigEndian.AppendUint32(chunk, crc32.ChecksumIEEE(chunk[len(chunk)-len(body)-len(kind):]))
}

func pngClaiming(t *testing.T, width, height uint32) []byte {
	t.Helper()
	const depth, truecolorAlpha = 8, 6
	ihdr := binary.BigEndian.AppendUint32(nil, width)
	ihdr = binary.BigEndian.AppendUint32(ihdr, height)
	ihdr = append(ihdr, depth, truecolorAlpha, 0, 0, 0)

	var idat bytes.Buffer
	if err := zlib.NewWriter(&idat).Close(); err != nil {
		t.Fatalf("empty pixel stream: %v", err)
	}
	return slices.Concat(pngSignature, pngChunk("IHDR", ihdr), pngChunk("IDAT", idat.Bytes()))
}

func bmpClaiming(width, height uint32) []byte {
	const headerBytes, infoBytes, planes, bitsPerPixel = 54, 40, 1, 24
	file := bytes.Clone(bmpSignature)
	for _, field := range []uint32{
		headerBytes, 0, headerBytes,
		infoBytes, width, height, planes | bitsPerPixel<<16,
		0, 0, 0, 0, 0, 0,
	} {
		file = binary.LittleEndian.AppendUint32(file, field)
	}
	return file
}

func opaque16Bit(area stdimage.Rectangle) stdimage.Image {
	img := stdimage.NewRGBA64(area)
	for i := range img.Pix {
		img.Pix[i] = 0xFF
	}
	return img
}

func TestCoversAreJudgedTheSameEverywhere(t *testing.T) {
	area := stdimage.Rect(0, 0, coverWidth, coverHeight)
	twoColors := color.Palette{color.Black, color.White}
	cases := []struct {
		name  string
		cover []byte
		want  error
	}{
		{"truecolor png", encodePNG(t, nrgbaCover(coverWidth, coverHeight)), nil},
		{"8-bit gray png", encodePNG(t, stdimage.NewGray(area)), nil},
		{"24-bit bmp", encodeBMP(t, nrgbaCover(coverWidth, coverHeight)), nil},
		{"paletted png", encodePNG(t, stdimage.NewPaletted(area, palette.WebSafe)), ErrPaletted},
		{"two-color png", encodePNG(t, stdimage.NewPaletted(area, twoColors)), ErrPaletted},
		{"paletted bmp", encodeBMP(t, stdimage.NewPaletted(area, palette.WebSafe)), ErrPaletted},
		{"16-bit rgb png", encodePNG(t, opaque16Bit(area)), Err16Bit},
		{"16-bit rgba png", encodePNG(t, stdimage.NewNRGBA64(area)), Err16Bit},
		{"16-bit gray png", encodePNG(t, stdimage.NewGray16(area)), Err16Bit},
		{"huge png", pngClaiming(t, 10_000_000, 10_000_000), ErrTooManyPixels},
		{"huge bmp", bmpClaiming(10_000_000, 10_000_000), ErrTooManyPixels},
		{"widest png", pngClaiming(t, 1<<31-1, 1), ErrTooManyPixels},
		{"tallest bmp", bmpClaiming(1, 1<<31-1), ErrTooManyPixels},
		{"one row over the limit", bmpClaiming(1<<14, 1<<14+1), ErrTooManyPixels},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := imageCarrier{}
			if err := c.Hide(bytes.NewReader(tc.cover), []byte("x"), &bytes.Buffer{}); err != tc.want {
				t.Errorf("Hide = %v, want %v", err, tc.want)
			}
			if n, err := c.Capacity(bytes.NewReader(tc.cover)); err != tc.want {
				t.Errorf("Capacity = %d, %v, want %v", n, err, tc.want)
			}
			if tc.want == nil {
				return
			}
			if _, err := c.Reveal(bytes.NewReader(tc.cover)); err != tc.want {
				t.Errorf("Reveal = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestImagesUpToTheLimitHaveCapacity(t *testing.T) {
	cases := []struct {
		name          string
		width, height int
	}{
		{"200-megapixel photo", 16_320, 12_240},
		{"at the limit", 1 << 14, 1 << 14},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := (tc.width*tc.height*channelsPerPixel - lengthPrefixBits) / bitsPerByte
			headers := map[string][]byte{
				"png": pngClaiming(t, uint32(tc.width), uint32(tc.height)),
				"bmp": bmpClaiming(uint32(tc.width), uint32(tc.height)),
			}
			for format, cover := range headers {
				if got, err := (imageCarrier{}).Capacity(bytes.NewReader(cover)); err != nil || got != want {
					t.Errorf("%s: Capacity = %d, %v, want %d", format, got, err, want)
				}
			}
		})
	}
}

func TestOutputIsTheFormatTheCatalogNames(t *testing.T) {
	if got := config.FormatDetails[Format].Output; got != "PNG" {
		t.Fatalf("the catalog names %q as the image output, this test expects PNG", got)
	}
	covers := map[string][]byte{
		"png": encodePNG(t, nrgbaCover(coverWidth, coverHeight)),
		"bmp": encodeBMP(t, nrgbaCover(coverWidth, coverHeight)),
	}
	for name, cover := range covers {
		t.Run(name, func(t *testing.T) {
			var stego bytes.Buffer
			if err := (imageCarrier{}).Hide(bytes.NewReader(cover), []byte("hi"), &stego); err != nil {
				t.Fatalf("Hide: %v", err)
			}
			if !bytes.HasPrefix(stego.Bytes(), pngSignature) {
				t.Fatalf("the output starts with % x, want the PNG signature", stego.Bytes()[:len(pngSignature)])
			}
		})
	}
}
