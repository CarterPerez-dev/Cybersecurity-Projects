/*
©AngelaMos | 2026
protocol.go

RESP request reader and reply writer for the Redis honeypot

The client chooses every length in this protocol, so each one is
checked against a fixed limit before it is used to loop, allocate, or
index. Replies go through a fixed buffer, which keeps a client that
never reads from making the sensor hold its answers in memory. Error
texts are the ones a real Redis server sends.
*/

package redisd

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/CarterPerez-dev/hive/internal/config"
)

const (
	maxArguments   = 1024
	maxCommandSize = 1 << 20

	lineEnd = "\r\n"
)

type protocolError string

func (e protocolError) Error() string {
	return "Protocol error: " + string(e)
}

const (
	errInlineLength    = protocolError("too big inline request")
	errMultibulkLength = protocolError("invalid multibulk length")
	errBulkLength      = protocolError("invalid bulk length")
	errQuotes          = protocolError("unbalanced quotes in request")
)

func newRequestReader(r io.Reader) *bufio.Reader {
	return bufio.NewReaderSize(r, config.DefaultMaxLineLength)
}

func readCommand(r *bufio.Reader) ([]string, error) {
	for {
		line, err := readLine(r)
		if err != nil {
			return nil, err
		}

		var args []string
		if count, ok := strings.CutPrefix(line, "*"); ok {
			args, err = readArguments(r, count)
		} else {
			args, err = splitInline(line)
		}
		if err != nil || len(args) > 0 {
			return args, err
		}
	}
}

func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", errInlineLength
	}
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(line), lineEnd), nil
}

func readArguments(r *bufio.Reader, header string) ([]string, error) {
	count, ok := parseLength(header)
	if !ok || count > maxArguments {
		return nil, errMultibulkLength
	}

	var args []string
	remaining := maxCommandSize
	for range count {
		arg, err := readBulk(r, remaining)
		if err != nil {
			return nil, err
		}
		remaining -= len(arg)
		args = append(args, arg)
	}
	return args, nil
}

func readBulk(r *bufio.Reader, limit int) (string, error) {
	line, err := readLine(r)
	if err != nil {
		return "", err
	}

	header, ok := strings.CutPrefix(line, "$")
	if !ok {
		return "", protocolError(fmt.Sprintf(
			"expected '$', got '%.1s'", line,
		))
	}

	size, ok := parseLength(header)
	if !ok || size < 0 || size > limit {
		return "", errBulkLength
	}

	var arg strings.Builder
	if _, err := io.CopyN(&arg, r, int64(size)); err != nil {
		return "", err
	}
	_, err = r.Discard(len(lineEnd))
	return arg.String(), err
}

func parseLength(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	return n, err == nil && strconv.Itoa(n) == s
}

func splitInline(line string) ([]string, error) {
	var (
		args    []string
		arg     strings.Builder
		started bool
		quote   byte
	)

	line += " "
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote == 0 && isSpace(c):
			if started {
				args = append(args, arg.String())
				arg.Reset()
			}
			started = false
			continue
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case quote != 0 && c == quote:
			if !isSpace(line[i+1]) {
				return nil, errQuotes
			}
			quote = 0
		case c == '\\' && isEscape(quote, line[i+1]):
			decoded, length := unescape(line[i+1:])
			arg.WriteByte(decoded)
			i += length
		default:
			arg.WriteByte(c)
		}
		started = true
	}

	if quote != 0 {
		return nil, errQuotes
	}
	return args, nil
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t'
}

func isEscape(quote, next byte) bool {
	return quote == '"' || quote == '\'' && next == quote
}

func unescape(s string) (decoded byte, length int) {
	if s[0] == 'x' && len(s) > 2 {
		if b, err := strconv.ParseUint(s[1:3], 16, 8); err == nil {
			return byte(b), 3
		}
	}
	if i := strings.IndexByte("nrtba", s[0]); i >= 0 {
		return "\n\r\t\b\a"[i], 1
	}
	return s[0], 1
}

type replyWriter struct {
	buf *bufio.Writer
}

func newReplyWriter(w io.Writer) *replyWriter {
	return &replyWriter{buf: bufio.NewWriter(w)}
}

var lineBreaks = strings.NewReplacer("\r", " ", "\n", " ")

func (w *replyWriter) WriteString(s string) {
	w.writeLine('+', lineBreaks.Replace(s))
}

func (w *replyWriter) WriteError(msg string) {
	w.writeLine('-', lineBreaks.Replace(msg))
}

func (w *replyWriter) WriteInt(n int) {
	w.writeLine(':', strconv.Itoa(n))
}

func (w *replyWriter) WriteArray(count int) {
	w.writeLine('*', strconv.Itoa(count))
}

func (w *replyWriter) WriteNull() {
	w.writeLine('$', "-1")
}

func (w *replyWriter) WriteBulk(s string) {
	w.writeLine('$', strconv.Itoa(len(s)))
	_, _ = w.buf.WriteString(s)
	_, _ = w.buf.WriteString(lineEnd)
}

func (w *replyWriter) writeLine(kind byte, s string) {
	_ = w.buf.WriteByte(kind)
	_, _ = w.buf.WriteString(s)
	_, _ = w.buf.WriteString(lineEnd)
}

func (w *replyWriter) Flush() error {
	return w.buf.Flush()
}
