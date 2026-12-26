/*
©AngelaMos | 2026
handler.go

MySQL wire protocol handler for the honeypot

Implements the MySQL client-server protocol at the packet level:
greeting handshake, authentication parsing, and query response
generation. Builds valid MySQL packets without external dependencies
to give full control over what gets logged and how the honeypot
responds to automated exploitation tools.

A client does not send its password, only a response computed from the
password and the salt of the greeting. Both are kept in the format that
hashcat (mode 11200) and John the Ripper (mysqlna) crack. The salt
follows the rules of a real server, because clients read it as text that
ends at the first NUL. A blank password has an empty response, but so
has a client that waits to be asked for another kind of login.
*/

package mysqld

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

const (
	comQuit      byte = 0x01
	comInitDB    byte = 0x02
	comQuery     byte = 0x03
	comFieldList byte = 0x04
	comPing      byte = 0x0e
)

const (
	clientProtocol41 uint32 = 1 << 9
	clientSecureConn uint32 = 1 << 15
	clientPluginAuth uint32 = 1 << 19
)

const statusAutocommit uint16 = 0x0002

const (
	serviceName = "mysql"
	authPlugin  = "mysql_native_password"

	loginHeaderSize = 32
	responseSize    = 20
	saltSize        = 20
	saltFirstPart   = 8
)

func writePacket(
	conn net.Conn, seq byte, data []byte,
) error {
	header := make([]byte, 4)
	header[0] = byte(len(data))
	header[1] = byte(len(data) >> 8)
	header[2] = byte(len(data) >> 16)
	header[3] = seq

	_, err := conn.Write(append(header, data...))
	return err
}

func readPacket(
	conn net.Conn,
) (byte, []byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return 0, nil, err
	}

	length := int(header[0]) |
		int(header[1])<<8 |
		int(header[2])<<16
	seq := header[3]

	if length == 0 {
		return seq, nil, nil
	}

	if length > 1<<20 {
		return seq, nil, fmt.Errorf(
			"packet too large: %d", length,
		)
	}

	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return seq, nil, err
	}

	return seq, payload, nil
}

func newSalt() []byte {
	salt := make([]byte, saltSize)
	_, _ = rand.Read(salt)
	for i := range salt {
		salt[i] &= 0x7f
		if salt[i] == 0 || salt[i] == '$' {
			salt[i]++
		}
	}
	return salt
}

func buildGreeting(
	version string, connID uint32, salt []byte,
) []byte {
	caps := clientProtocol41 |
		clientSecureConn |
		clientPluginAuth

	var buf []byte
	buf = append(buf, 10)
	buf = append(buf, version...)
	buf = append(buf, 0)

	id := make([]byte, 4)
	binary.LittleEndian.PutUint32(id, connID)
	buf = append(buf, id...)

	buf = append(buf, salt[:saltFirstPart]...)
	buf = append(buf, 0)

	lo := make([]byte, 2)
	binary.LittleEndian.PutUint16(
		lo, uint16(caps&0xFFFF),
	)
	buf = append(buf, lo...)

	buf = append(buf, 0x21)

	st := make([]byte, 2)
	binary.LittleEndian.PutUint16(st, statusAutocommit)
	buf = append(buf, st...)

	hi := make([]byte, 2)
	binary.LittleEndian.PutUint16(
		hi, uint16((caps>>16)&0xFFFF),
	)
	buf = append(buf, hi...)

	buf = append(buf, saltSize+1)
	buf = append(buf, make([]byte, 10)...)
	buf = append(buf, salt[saltFirstPart:]...)
	buf = append(buf, 0)
	buf = append(buf, authPlugin...)
	buf = append(buf, 0)

	return buf
}

type clientLogin struct {
	username string
	response []byte
	blank    bool
}

func parseLogin(data []byte) clientLogin {
	if len(data) < loginHeaderSize {
		return clientLogin{}
	}

	username, rest, _ := bytes.Cut(data[loginHeaderSize:], []byte{0})
	login := clientLogin{username: string(username)}
	if len(rest) == 0 || int(rest[0]) >= len(rest) {
		return login
	}

	end := 1 + int(rest[0])
	login.response = rest[1:end]
	login.blank = end == 1 &&
		(end == len(rest) || bytes.Contains(rest, []byte(authPlugin)))
	return login
}

func (l clientLogin) captured(salt []byte) map[string]string {
	fields := map[string]string{
		"username":    l.username,
		"auth_method": authPlugin,
	}
	if l.blank {
		fields["password"] = ""
	}
	if len(l.response) == responseSize {
		fields["hash"] = fmt.Sprintf("$mysqlna$%x*%x", salt, l.response)
	}
	return fields
}

func okPacket() []byte {
	return []byte{
		0x00,
		0x00,
		0x00,
		0x02, 0x00,
		0x00, 0x00,
	}
}

func errPacket(
	code uint16, state, msg string,
) []byte {
	var buf []byte
	buf = append(buf, 0xFF)

	ec := make([]byte, 2)
	binary.LittleEndian.PutUint16(ec, code)
	buf = append(buf, ec...)

	buf = append(buf, '#')

	padded := state
	if len(padded) > 5 {
		padded = padded[:5]
	}
	for len(padded) < 5 {
		padded += " "
	}
	buf = append(buf, padded...)
	buf = append(buf, msg...)

	return buf
}

func eofPacket() []byte {
	return []byte{0xFE, 0x00, 0x00, 0x02, 0x00}
}

func lenEncInt(n int) []byte {
	if n < 251 {
		return []byte{byte(n)}
	}
	if n < 1<<16 {
		b := make([]byte, 3)
		b[0] = 0xFC
		binary.LittleEndian.PutUint16(b[1:], uint16(n))
		return b
	}
	b := make([]byte, 4)
	b[0] = 0xFD
	b[1] = byte(n)
	b[2] = byte(n >> 8)
	b[3] = byte(n >> 16)
	return b
}

func lenEncString(s string) []byte {
	return append(lenEncInt(len(s)), s...)
}

func columnDef(name string) []byte {
	var buf []byte
	buf = append(buf, lenEncString("def")...)
	buf = append(buf, lenEncString("")...)
	buf = append(buf, lenEncString("")...)
	buf = append(buf, lenEncString("")...)
	buf = append(buf, lenEncString(name)...)
	buf = append(buf, lenEncString(name)...)
	buf = append(buf, 0x0C)
	buf = append(buf, 0x21, 0x00)
	buf = append(buf, 0x00, 0x01, 0x00, 0x00)
	buf = append(buf, 0xFD)
	buf = append(buf, 0x01, 0x00)
	buf = append(buf, 0x00)
	buf = append(buf, 0x00, 0x00)
	return buf
}

func answer(
	conn net.Conn, seq byte, data []byte, known map[string]string,
) error {
	switch data[0] {
	case comPing, comInitDB:
		return writePacket(conn, seq+1, okPacket())

	case comQuery:
		result := handleQuery(string(data[1:]), known)
		if result == nil {
			return writePacket(conn, seq+1, okPacket())
		}
		return writeResultSet(conn, seq, result)

	default:
		return writePacket(
			conn, seq+1,
			errPacket(1047, "08S01", "Unknown command"),
		)
	}
}

func writeResultSet(
	conn net.Conn, seq byte, res *queryResult,
) error {
	seq++
	if err := writePacket(
		conn, seq, lenEncInt(len(res.columns)),
	); err != nil {
		return err
	}

	for _, col := range res.columns {
		seq++
		if err := writePacket(
			conn, seq, columnDef(col),
		); err != nil {
			return err
		}
	}

	seq++
	if err := writePacket(
		conn, seq, eofPacket(),
	); err != nil {
		return err
	}

	for _, row := range res.rows {
		seq++
		var rowBuf []byte
		for _, val := range row {
			rowBuf = append(
				rowBuf, lenEncString(val)...,
			)
		}
		if err := writePacket(
			conn, seq, rowBuf,
		); err != nil {
			return err
		}
	}

	seq++
	return writePacket(conn, seq, eofPacket())
}
