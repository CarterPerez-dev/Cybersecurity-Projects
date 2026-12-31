/*
©AngelaMos | 2026
limits_test.go

Tests that oversized covers and images are refused without being encoded or decoded as a whole

skip2 gets the first 293 bytes of a cover, more than the largest supported
symbol holds. bmpClaiming makes the huge images, a header without pixels.

Tests:
  Only an image with the size of a symbol is decoded
  A cover of 4 MiB is refused without using much memory
  The longest covers are 288 digits, 174 capitals or 119 other bytes
  A stego saved again as a JPEG of quality 80 can still be revealed

Connects to:
  qr.go, matrix.go - the code under test
  qr_test.go - has testCover and qrRandom()
*/

package qr

import (
	"bytes"
	"encoding/binary"
	stdimage "image"
	"image/jpeg"
	"runtime"
	"strings"
	"testing"

	_ "golang.org/x/image/bmp"
)

func bmpClaiming(side uint32) []byte {
	const headerBytes, infoBytes, planes, bitsPerPixel = 54, 40, 1, 24
	file := []byte("BM")
	for _, field := range []uint32{
		headerBytes, 0, headerBytes,
		infoBytes, side, side, planes | bitsPerPixel<<16,
		0, 0, 0, 0, 0, 0,
	} {
		file = binary.LittleEndian.AppendUint32(file, field)
	}
	return file
}

func TestOnlySymbolSizedImagesAreDecoded(t *testing.T) {
	widest := uint32((symbolSize(maxSupportedVersion) + 2*quietZoneModules) * modulePixels)
	for _, side := range []uint32{10_000_000, 60_000, widest + modulePixels*versionSizeStep, widest - 1} {
		data := bmpClaiming(side)
		if (qrCarrier{}).Sniff(bytes.NewReader(data)) {
			t.Errorf("Sniff accepted a %d-pixel square", side)
		}
		if _, err := (qrCarrier{}).Reveal(bytes.NewReader(data)); err != ErrNotQR {
			t.Errorf("Reveal of a %d-pixel square = %v, want ErrNotQR", side, err)
		}
	}
	if _, err := (qrCarrier{}).Reveal(bytes.NewReader(bmpClaiming(widest))); err == nil || err == ErrNotQR {
		t.Errorf("Reveal of a %d-pixel square without pixels = %v, want a decode error", widest, err)
	}
}

func TestStegoSurvivesHighQualityJPEG(t *testing.T) {
	secret := []byte("still readable")
	var stego, resaved bytes.Buffer
	if err := (qrCarrier{}).Hide(strings.NewReader(testCover), secret, &stego); err != nil {
		t.Fatalf("Hide: %v", err)
	}
	img, _, err := stdimage.Decode(&stego)
	if err != nil {
		t.Fatalf("decode stego: %v", err)
	}
	if err := jpeg.Encode(&resaved, img, &jpeg.Options{Quality: 80}); err != nil {
		t.Fatalf("encode jpeg: %v", err)
	}
	if got, err := (qrCarrier{}).Reveal(&resaved); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Reveal after a JPEG re-save = %q, %v, want %q", got, err, secret)
	}
}

func TestOversizedCoverIsNotEncoded(t *testing.T) {
	const coverBytes, allocationLimit = 4 << 20, 16 << 20
	cover := qrRandom(coverBytes, 3)
	calls := map[string]func(t *testing.T){
		"Capacity": func(t *testing.T) {
			if n, err := (qrCarrier{}).Capacity(bytes.NewReader(cover)); n != 0 || err != nil {
				t.Errorf("Capacity = %d, %v, want 0", n, err)
			}
		},
		"Hide": func(t *testing.T) {
			if err := (qrCarrier{}).Hide(bytes.NewReader(cover), []byte("x"), &bytes.Buffer{}); err != ErrCoverTooLarge {
				t.Errorf("Hide = %v, want ErrCoverTooLarge", err)
			}
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			call(t)
			runtime.ReadMemStats(&after)
			if spent := after.TotalAlloc - before.TotalAlloc; spent > allocationLimit {
				t.Errorf("%s allocated %d MiB to refuse a %d MiB cover", name, spent>>20, coverBytes>>20)
			}
		})
	}
}

func TestLongestCoverOfEachAlphabetIsAccepted(t *testing.T) {
	for char, longest := range map[string]int{"7": 288, "A": 174, "a": 119, "\u00e9": 59} {
		for length, want := range map[int]error{longest: nil, longest + 1: ErrCoverTooLarge} {
			cover := strings.Repeat(char, length)
			if err := (qrCarrier{}).Hide(strings.NewReader(cover), []byte("x"), &bytes.Buffer{}); err != want {
				t.Errorf("Hide behind %d x %q = %v, want %v", length, char, err, want)
			}
			if n, err := (qrCarrier{}).Capacity(strings.NewReader(cover)); err != nil || (n > 0) != (want == nil) {
				t.Errorf("Capacity of %d x %q = %d, %v", length, char, n, err)
			}
		}
	}
}
