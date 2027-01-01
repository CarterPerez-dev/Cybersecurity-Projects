/*
©AngelaMos | 2026
lookup_test.go

End-to-end tests for breach lookups that something else answers

A company proxy that inspects TLS answers for the Pwned Passwords API with a
certificate of its own, which the computers of the company trust. Here the test
is that proxy, and SSL_CERT_FILE makes portia trust it. Go reads this variable
on Linux and asks the system on macOS and Windows, so the tests need Linux.

Tests:
  An answer that is not a complete list of hashes is a failed lookup in every
    format, never a password that was not breached, and the scan exits 0
  The reason is on stderr and in the JSON and SARIF reports, without the hash
    prefix that a web page or a redirect can repeat
  A complete list decides whether the password was breached, in every format
  The password is looked up without the connection string or URL around it, and
    without the Base64 of a Kubernetes Secret
  If the file leaves open what the password is, every text that it can be is
    looked up, and a short one behind a user name proves nothing
  Only a breach counts if the file has the password with an escape in it, or if
    the file may not be text in a single encoding
*/

package cli

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	apiHost  = "api.pwnedpasswords.com"
	failed   = "failed"
	clean    = "clean"
	breached = "breached"
)

func hashOf(secret string) (prefix, suffix string) {
	hash := fmt.Sprintf("%X", sha1.Sum([]byte(secret)))
	return hash[:5], hash[5:]
}

func hashList(last string) string {
	var list strings.Builder
	for i := range 800 {
		_, suffix := hashOf(strconv.Itoa(i))
		list.WriteString(suffix + ":0\r\n")
	}
	return list.String() + last
}

func certificateFor(t *testing.T, host string) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		DNSNames:              []string{host},
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(
		rand.Reader, template, template, &key.PublicKey, key,
	)
	require.NoError(t, err)

	file := filepath.Join(t.TempDir(), "company.pem")
	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(
		&pem.Block{Type: "CERTIFICATE", Bytes: der},
	), 0o600))
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, file
}

func inUTF16(text string) string {
	var encoded []byte
	for _, unit := range utf16.Encode([]rune(text)) {
		encoded = binary.BigEndian.AppendUint16(encoded, unit)
	}
	return string(encoded)
}

func ok(body string) string {
	return fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body,
	)
}

func answerLookups(t *testing.T, cmd *exec.Cmd, response string) {
	t.Helper()
	certificate, file := certificateFor(t, apiHost)
	config := &tls.Config{Certificates: []tls.Certificate{certificate}}

	proxy := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodConnect+" "+apiHost+":443",
				r.Method+" "+r.Host)
			conn, _, err := http.NewResponseController(w).Hijack()
			if !assert.NoError(t, err) {
				return
			}
			inspected := tls.Server(conn, config)
			defer inspected.Close() //nolint:errcheck
			_, err = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
			assert.NoError(t, err)
			_, err = http.ReadRequest(bufio.NewReader(inspected))
			assert.NoError(t, err)
			io.WriteString(inspected, response) //nolint:errcheck
		},
	))
	t.Cleanup(proxy.Close)
	cmd.Env = append(
		cmd.Env, "HTTPS_PROXY="+proxy.URL, "SSL_CERT_FILE="+file,
	)
}

func TestLookupsOnlyCountWithACompleteAnswer(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("needs SSL_CERT_FILE")
	}

	const (
		password    = "xK9mP2vL5nQ8jR3t"
		bracket     = "Welcome2024<Rain"
		closing     = "v3Vth1Ls6}"
		quoted      = "*Winter2024'!"
		polish      = "Zażółć99-1234"
		escapedLine = `{"password": "Kr\u00e4uter7tee!x9"}` + "\n"
		doubledLine = "password: 's3cr-word-99''s'\n"
	)
	prefix, suffix := hashOf(password)
	_, bracketSuffix := hashOf(bracket)
	_, closingSuffix := hashOf(closing)
	_, quotedSuffix := hashOf(quoted)
	_, shortSuffix := hashOf("hunter2")
	_, polishSuffix := hashOf(polish)
	page := "https://" + apiHost + "/range/" + prefix

	answers := map[string]struct {
		line     string
		response string
		outcome  string
	}{
		"a web page": {
			passwordLine, ok("<p>" + page + " is blocked</p>"), failed,
		},
		"a redirect": {
			passwordLine,
			"HTTP/1.1 302 Found\r\nLocation: https://login.test/%zz?" + page +
				"\r\nContent-Length: 0\r\n\r\n",
			failed,
		},
		"a web page behind an empty answer": {
			passwordLine, ok("") + "<p>" + page + " is blocked</p>", failed,
		},
		"a JSON message": {passwordLine, ok(`{"message":"blocked"}`), failed},
		"nothing":        {passwordLine, ok(""), failed},
		"half of a list": {
			passwordLine, ok(hashList(suffix + ":7")[:16_000]), failed,
		},
		"a list with it": {
			passwordLine, ok(hashList(suffix + ":7")), breached,
		},
		"a list with it, for a connection string": {
			"url=jdbc:mysql://db?user=a&password=" + password + "&ssl=true\n",
			ok(hashList(suffix + ":7")), breached,
		},
		"a list with it, and it has an angle bracket in a connection string": {
			`{"Db": "Server=db;User Id=sa;Password=` + bracket + `;App=x"}`,
			ok(hashList(bracketSuffix + ":7")), breached,
		},
		"a list with it, for the address of a repository": {
			"url = https://bob:" + password + "@git.acme.io/app.git\n",
			ok(hashList(suffix + ":7")), breached,
		},
		"a list with it, for a Kubernetes Secret": {
			"password: " + base64.StdEncoding.EncodeToString([]byte(password)),
			ok(hashList(suffix + ":7")), breached,
		},
		"a list with it, for the settings of a Helm chart": {
			`helm install db x --set "auth.password=` + password +
				`,auth.database=shop"` + "\n",
			ok(hashList(suffix + ":7")), breached,
		},
		"a list with it, for a command that replaces a line": {
			"sed -i 's/^DB_PASSWORD=.*/DB_PASSWORD=" + password + "/' .env\n",
			ok(hashList(suffix + ":7")), breached,
		},
		"a list with it, in bold": {
			"**Password: " + password + "**\n",
			ok(hashList(suffix + ":7")), breached,
		},
		"a list with it, below a comment and next to a key": {
			"  # Database password:\n  \"db_password\": \"" + password + "\",\n",
			ok(hashList(suffix + ":7")),
			breached,
		},
		"a list with it, in the first line of a YAML block": {
			"  .env: |\n    DB_PASSWORD=" + closing + "\n",
			ok(hashList(closingSuffix + ":7")), breached,
		},
		"a list with it, and it may end in the bracket behind it": {
			"kubectl set env deploy/app PASSWORD=" + closing + "\n",
			ok(hashList(closingSuffix + ":7")), breached,
		},
		"a list with it, behind a user name": {
			"CURLOPT_USERPWD => 'bob:" + password + "',\n",
			ok(hashList(suffix + ":7")), breached,
		},
		"a list with it, in quotes for openssl": {
			`openssl enc -aes-256-cbc -pass "pass:` + password + `" -in a` + "\n",
			ok(hashList(suffix + ":7")),
			breached,
		},
		"a list with it, and another command in the same quotes": {
			`export PASSWORD="` + password + `&&make"` + "\n",
			ok(hashList(suffix + ":7")), breached,
		},
		"a list with it, at the end of a sentence": {
			"Password: " + password + ".\n",
			ok(hashList(suffix + ":7")), breached,
		},
		"a list with it, and it has a quote in it": {
			"DB_PASSWORD=" + quoted + "\n",
			ok(hashList(quotedSuffix + ":7")), breached,
		},
		"a list with only the text in front of the quote": {
			"tool --password '" + password + `'"'"'!'` + "\n",
			ok(hashList("")), failed,
		},
		"a list without it, behind a user name": {
			"CURLOPT_USERPWD => 'bob:" + password + "',\n",
			ok(hashList("")), clean,
		},
		"a list without it, in front of a bracket": {
			"{user: bob, password: " + password + "}\n",
			ok(hashList("")), clean,
		},
		"a list with only the short text behind a user name": {
			"CURLOPT_USERPWD => 'bob:hunter2',\n",
			ok(hashList(shortSuffix + ":7")), failed,
		},
		"a list with it, and another setting behind a comma": {
			`helm install db x --set "auth.password=` + password +
				`,auth.database=shop1"` + "\n",
			ok(hashList(suffix + ":7")), breached,
		},
		"a list without it, and it ends in the stars of a bold text": {
			"**To log in, use --password " + password + "**\n",
			ok(hashList("")), failed,
		},
		"a list without it, and another setting behind a comma": {
			`helm install db x --set "auth.password=correcthorse,` +
				`auth.database=shop1"` + "\n",
			ok(hashList("")), failed,
		},
		"a list without it, and another parameter in XML": {
			"<url>jdbc:mysql://db/app?user=root&amp;password=root123&amp;" +
				"useSSL=false</url>\n",
			ok(hashList("")), failed,
		},
		"a list without it": {passwordLine, ok(hashList("")), clean},
		"a list without it, and it has an escape": {
			escapedLine, ok(hashList("")), failed,
		},
		"a list without it, and it has a doubled quote": {
			doubledLine, ok(hashList("")), failed,
		},
		"a list without it, and it has an escape of PowerShell": {
			"ConvertTo-SecureString \"Pa`$`$w0rd2024\" -AsPlainText -Force\n",
			ok(hashList("")), failed,
		},
		"a list without it, and it has a variable": {
			`DB_PASSWORD="Winter$YEAR-Rain"` + "\n", ok(hashList("")), failed,
		},
		"a list without it, for UTF-16": {
			inUTF16("\ufeffA=1\n" + passwordLine), ok(hashList("")), clean,
		},
		"a list without it, for UTF-16 with plain text in it": {
			inUTF16("\ufeffA=1\n") + passwordLine, ok(hashList("")), failed,
		},
		"a list without it, for a binary file": {
			"\x00" + passwordLine, ok(hashList("")), failed,
		},
		"a list with it, for UTF-16 without a byte order mark": {
			inUTF16("A=1\nDB_PASSWORD=" + polish),
			ok(hashList(polishSuffix + ":7")), breached,
		},
	}
	formats := map[string]map[string]string{
		"terminal": {
			failed:   "lookup failed, breach status unknown",
			clean:    "not found in breaches",
			breached: "FOUND IN BREACHES (7 occurrences)",
		},
		"json": {
			failed:   `"hibp_status": "error"`,
			clean:    `"hibp_status": "clean"`,
			breached: `"breach_count": 7`,
		},
		"sarif": {
			failed:   `"hibp_failed": true`,
			clean:    `"hibp_breached": false`,
			breached: `"breach_count": 7`,
		},
	}

	for name, answer := range answers {
		for format, texts := range formats {
			t.Run(name+", "+format, func(t *testing.T) {
				t.Parallel()
				dir := writeTree(t, map[string]string{"config": answer.line})
				cmd := portiaCommand(
					t, dir, "scan", "--hibp", "--format", format,
				)
				answerLookups(t, cmd, answer.response)
				got := outcomeOf(t, cmd)

				assert.Equal(t, 0, got.code, got.stderr)
				for outcome, text := range texts {
					assert.Equal(t, outcome == answer.outcome,
						strings.Contains(got.stdout, text), got.stdout)
				}

				const reason = "1 HIBP lookup(s) failed: HIBP "
				isFailure := answer.outcome == failed
				isRepeated := isFailure && format != "terminal"
				assert.Equal(t, isFailure,
					strings.Contains(got.stderr, reason), got.stderr)
				assert.Equal(t, isRepeated,
					strings.Contains(got.stdout, reason), got.stdout)
				assert.NotContains(t, got.stderr+got.stdout, prefix)
			})
		}
	}
}
