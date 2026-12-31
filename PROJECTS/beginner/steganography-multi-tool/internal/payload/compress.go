/*
©AngelaMos | 2026
compress.go

Optional flate compression applied before encryption in the payload envelope

A small file can inflate to a thousand times its size, so decompress stops at
256 MiB. compress refuses more than that as well, so that Pack never builds an
envelope that Unpack would refuse.

Connects to:
  envelope.go - calls both functions
  payload.go - has the limit, and calls compress() in EnvelopeSize
*/

package payload

import (
	"bytes"
	"compress/flate"
	"io"
)

func compress(data []byte) ([]byte, error) {
	if len(data) > maxCompressible {
		return nil, ErrOverCompressLimit
	}
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decompress(data []byte) ([]byte, error) {
	r := flate.NewReader(bytes.NewReader(data))
	defer func() { _ = r.Close() }()
	out, err := io.ReadAll(io.LimitReader(r, maxCompressible+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxCompressible {
		return nil, ErrOverCompressLimit
	}
	return out, nil
}
