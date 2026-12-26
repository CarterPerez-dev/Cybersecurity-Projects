/*
©AngelaMos | 2026
decode.go

Decodes URL-encoded text as PHP does

The standard library refuses text with a broken escape and drops form
fields that contain one or a semicolon. PHP refuses nothing. A percent
sign that starts no escape stands for itself there, and passwords such
as "100%" reach the application. The honeypot claims to run PHP and has
to read what an attacker sent, so it uses these functions instead.
*/

package httpd

import (
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
)

var escape = regexp.MustCompile(`%[0-9a-fA-F]{2}`)

func unescape(text string) string {
	return escape.ReplaceAllStringFunc(text, func(code string) string {
		decoded, _ := hex.DecodeString(code[1:])
		return string(decoded)
	})
}

func parseForm(encoded string) url.Values {
	form := make(url.Values)
	for field := range strings.SplitSeq(encoded, "&") {
		name, value, _ := strings.Cut(
			strings.ReplaceAll(field, "+", " "), "=",
		)
		form.Add(unescape(name), unescape(value))
	}
	return form
}
