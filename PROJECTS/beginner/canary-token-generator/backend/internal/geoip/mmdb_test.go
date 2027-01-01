/*
©AngelaMos | 2026
mmdb_test.go

Makes small databases in the format of MaxMind for the tests

mmdb returns a file with the same record for every address. The format is
described at https://maxmind.github.io/MaxMind-DB/. Only the types that the
tests need can be written: text, maps, lists, and numbers of 16 and 32 bits.

Connects to:
  update_test.go - makes the city and the ASN files with mmdb()
*/

package geoip

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
)

const (
	mmdbString = 2
	mmdbUint16 = 5
	mmdbUint32 = 6
	mmdbMap    = 7
	mmdbArray  = 11

	mmdbSeparatorBytes = 16
)

func mmdb(databaseType string, record map[string]any) []byte {
	const nodeCount = 1
	toRecord := []byte{0, 0, nodeCount + mmdbSeparatorBytes}

	var file bytes.Buffer
	file.Write(toRecord)
	file.Write(toRecord)
	file.Write(make([]byte, mmdbSeparatorBytes))
	mmdbEncode(&file, record)
	file.WriteString("\xab\xcd\xefMaxMind.com")
	mmdbEncode(&file, map[string]any{
		"binary_format_major_version": uint16(2),
		"database_type":               databaseType,
		"ip_version":                  uint16(6),
		"node_count":                  uint32(nodeCount),
		"record_size":                 uint16(24),
	})
	return file.Bytes()
}

func mmdbEncode(out *bytes.Buffer, value any) {
	switch v := value.(type) {
	case string:
		mmdbControl(out, mmdbString, len(v))
		out.WriteString(v)
	case uint16:
		mmdbControl(out, mmdbUint16, 2)
		out.Write(binary.BigEndian.AppendUint16(nil, v))
	case uint32:
		mmdbControl(out, mmdbUint32, 4)
		out.Write(binary.BigEndian.AppendUint32(nil, v))
	case map[string]any:
		mmdbControl(out, mmdbMap, len(v))
		for key, item := range v {
			mmdbEncode(out, key)
			mmdbEncode(out, item)
		}
	case []any:
		mmdbControl(out, mmdbArray, len(v))
		for _, item := range v {
			mmdbEncode(out, item)
		}
	default:
		panic(fmt.Sprintf("mmdb: no encoding for %T", value))
	}
}

func mmdbControl(out *bytes.Buffer, kind, size int) {
	const (
		typeShift     = 5
		firstExtended = 8
		sizeInNext    = 29
	)
	inFirstByte := min(size, sizeInNext)
	if kind < firstExtended {
		out.WriteByte(toByte(kind<<typeShift | inFirstByte))
	} else {
		out.WriteByte(toByte(inFirstByte))
		out.WriteByte(toByte(kind - firstExtended + 1))
	}
	if size >= sizeInNext {
		out.WriteByte(toByte(size - sizeInNext))
	}
}

func toByte(n int) byte {
	if n < 0 || n > math.MaxUint8 {
		panic(fmt.Sprintf("mmdb: %d does not fit into a byte", n))
	}
	return byte(n)
}
