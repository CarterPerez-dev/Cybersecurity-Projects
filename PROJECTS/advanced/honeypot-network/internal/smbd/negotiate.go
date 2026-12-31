/*
©AngelaMos | 2026
negotiate.go

SMB negotiate protocol handler for the honeypot

Parses NetBIOS session framing and detects SMB1/SMB2 negotiate
requests. Builds minimal negotiate responses that are valid enough
for masscan, smbclient, and impacket to identify the service as SMB.
Only handles the initial negotiate exchange since full SMB session
setup requires 15+ message types.

To an SMB2 client the answers are those of a server that speaks SMB 2.0
and 2.1. A client that offers only newer dialects is told so, as MS-SMB2
requires. Clients ignore a message without the flag that marks it as a
reply.

The answer to an SMB1 client always picks its first dialect, repeats no
ID of the request, and names no domain. That is too little for nmap,
both for -sV and for its SMB1 scripts.
*/

package smbd

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"time"

	"github.com/google/uuid"
)

const (
	smb2HeaderSize      = 64
	smb2NegotiationSize = 65
	smb2ErrorSize       = 9
	maxDialects         = 32

	dialectSMB20 = 0x0202
	dialectSMB21 = 0x0210

	statusSuccess      = 0
	statusNotSupported = 0xC00000BB

	flagServerToClient = 1
	signingEnabled     = 1

	capabilityDFS      = 1
	capabilityLeasing  = 2
	capabilityLargeMTU = 4
)

var (
	smb2Magic = [4]byte{0xFE, 'S', 'M', 'B'}
	smb1Magic = [4]byte{0xFF, 'S', 'M', 'B'}
)

func readNBFrame(conn net.Conn) ([]byte, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return nil, err
	}

	length := int(hdr[1])<<16 |
		int(hdr[2])<<8 |
		int(hdr[3])
	if length == 0 || length > 1<<20 {
		return nil, fmt.Errorf(
			"invalid frame length: %d", length,
		)
	}

	data := make([]byte, length)
	_, err := io.ReadFull(conn, data)
	return data, err
}

func writeNBFrame(
	conn net.Conn, data []byte,
) error {
	hdr := make([]byte, 4)
	hdr[1] = byte(len(data) >> 16)
	hdr[2] = byte(len(data) >> 8)
	hdr[3] = byte(len(data))

	_, err := conn.Write(append(hdr, data...))
	return err
}

func detectVersion(data []byte) int {
	if len(data) < 4 {
		return 0
	}

	if data[0] == smb2Magic[0] &&
		data[1] == smb2Magic[1] &&
		data[2] == smb2Magic[2] &&
		data[3] == smb2Magic[3] {
		return 2
	}

	if data[0] == smb1Magic[0] &&
		data[1] == smb1Magic[1] &&
		data[2] == smb1Magic[2] &&
		data[3] == smb1Magic[3] {
		return 1
	}

	return 0
}

func buildNegotiateResponse(
	version int, request []byte, guid uuid.UUID,
) []byte {
	if version == 2 {
		return buildSMB2Response(request, guid)
	}
	return buildSMB1Response()
}

func buildSMB2Response(request []byte, guid uuid.UUID) []byte {
	offered := offeredDialects(request)
	for _, dialect := range []uint16{dialectSMB21, dialectSMB20} {
		if slices.Contains(offered, dialect) {
			return append(
				smb2Header(request, statusSuccess),
				smb2Negotiation(dialect, guid)...,
			)
		}
	}
	return append(
		smb2Header(request, statusNotSupported), smb2Error()...,
	)
}

func smb2Header(request []byte, status uint32) []byte {
	header := make([]byte, smb2HeaderSize)
	copy(header, smb2Magic[:])
	binary.LittleEndian.PutUint16(header[4:], smb2HeaderSize)
	binary.LittleEndian.PutUint32(header[8:], status)
	binary.LittleEndian.PutUint16(header[14:], 1)
	binary.LittleEndian.PutUint32(header[16:], flagServerToClient)
	if len(request) >= smb2HeaderSize {
		copy(header[24:32], request[24:])
	}
	return header
}

func smb2Negotiation(dialect uint16, guid uuid.UUID) []byte {
	capabilities, maxSize := uint32(capabilityDFS), uint32(64<<10)
	if dialect == dialectSMB21 {
		capabilities |= capabilityLeasing | capabilityLargeMTU
		maxSize = 1 << 20
	}

	body := make([]byte, smb2NegotiationSize)
	binary.LittleEndian.PutUint16(body, smb2NegotiationSize)
	binary.LittleEndian.PutUint16(body[2:], signingEnabled)
	binary.LittleEndian.PutUint16(body[4:], dialect)
	copy(body[8:24], guid[:])
	binary.LittleEndian.PutUint32(body[24:], capabilities)
	binary.LittleEndian.PutUint32(body[28:], maxSize)
	binary.LittleEndian.PutUint32(body[32:], maxSize)
	binary.LittleEndian.PutUint32(body[36:], maxSize)
	binary.LittleEndian.PutUint64(body[40:], fileTime(time.Now()))
	binary.LittleEndian.PutUint16(
		body[56:], smb2HeaderSize+smb2NegotiationSize-1,
	)
	return body
}

func smb2Error() []byte {
	body := make([]byte, smb2ErrorSize)
	binary.LittleEndian.PutUint16(body, smb2ErrorSize)
	return body
}

func fileTime(t time.Time) uint64 {
	epoch := time.Date(1601, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	return uint64(t.Unix()-epoch)*1e7 + uint64(t.Nanosecond()/100)
}

func buildSMB1Response() []byte {
	resp := make([]byte, 32+37)

	copy(resp[0:4], smb1Magic[:])
	resp[4] = 0x72
	resp[9] = 0x98
	binary.LittleEndian.PutUint16(
		resp[10:12], 0x4001,
	)

	off := 32
	resp[off] = 17
	resp[off+3] = 0x03
	binary.LittleEndian.PutUint16(
		resp[off+4:off+6], 1,
	)
	binary.LittleEndian.PutUint16(
		resp[off+6:off+8], 1,
	)
	binary.LittleEndian.PutUint32(
		resp[off+8:off+12], 1<<16,
	)
	binary.LittleEndian.PutUint32(
		resp[off+12:off+16], 1<<16,
	)

	return resp
}

func offeredDialects(request []byte) []uint16 {
	const listOffset = smb2HeaderSize + 36
	if len(request) < listOffset || detectVersion(request) != 2 {
		return nil
	}

	count := int(binary.LittleEndian.Uint16(request[smb2HeaderSize+2:]))
	if count > maxDialects {
		return nil
	}

	list := request[listOffset:]
	var dialects []uint16
	for i := range min(count, len(list)/2) {
		dialects = append(
			dialects, binary.LittleEndian.Uint16(list[2*i:]),
		)
	}
	return dialects
}

func dialectNames(dialects []uint16) []string {
	var names []string
	for _, dialect := range dialects {
		names = append(names, fmt.Sprintf("0x%04x", dialect))
	}
	return names
}
