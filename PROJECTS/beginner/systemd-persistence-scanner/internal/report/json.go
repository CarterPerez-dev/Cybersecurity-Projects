/*
©AngelaMos | 2026
json.go

Structured JSON output formatter for scan results

Serializes the full ScanResult to JSON with indentation for human
readability. Outputs to stdout for piping into jq, SIEM ingestion,
or file redirection. encoding/json writes a nil slice as null, which jq
cannot iterate over, so a scan without findings gets an empty list. It
also escapes the control characters below space but leaves DEL and the
C1 range as they are. A terminal obeys those too, so they are escaped
here, which reads the same to a parser. The characters <, > and & stay
as they are: the default escapes them for web pages, and evidence such
as "bash -i >& /dev/tcp" would be hard to read.
*/

package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"unicode/utf8"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

var unescapedControls = regexp.MustCompile(`[\x{7f}-\x{9f}]`)

func PrintJSON(result types.ScanResult) error {
	if result.Findings == nil {
		result.Findings = []types.Finding{}
	}

	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(result); err != nil {
		return fmt.Errorf("encoding json: %w", err)
	}

	data := unescapedControls.ReplaceAllFunc(
		out.Bytes(), func(char []byte) []byte {
			r, _ := utf8.DecodeRune(char)
			return fmt.Appendf(nil, `\u%04x`, r)
		},
	)
	if _, err := os.Stdout.Write(data); err != nil {
		return fmt.Errorf("writing json: %w", err)
	}
	return nil
}
