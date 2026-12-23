/*
©AngelaMos | 2026
client_test.go

Tests for hibp/client.go

Tests:
  sha1Hash produces correct uppercase hex SHA-1 for known input
  Check() identifies breached secrets and returns the correct count
  Check() correctly marks clean secrets as not breached
  LRU cache prevents duplicate HTTP calls for the same secret
  A response cut short is an error, is not cached, and never yields a count
  So is every answer that is not a list of 800 or more hashes with their counts
  A complete list is accepted with 800 and with 2,200 entries, with or without
    a line break at the end, and in lower case
  A response without a length, a last chunk, or a checksum could be cut short,
    so it is an error. HTTP/2 needs none of them, because it marks the end
  An entry with the count 0 is padding and not a breach
  A secret that is not UTF-8 is an error, because the list has hashes of UTF-8
  So is a secret with an escape, a variable, or another parameter in it, unless
    the list has it the way it is written
  A text in Base64 is looked up as it is and decoded, and any other text once
  A redirect is an error, and nobody asks the address it leads to
  The errors never contain the hash prefix, also when they quote an answer that
    repeats the address
  What fails in the same way gives the same error each time: broken connections
    from different ports or at different places of an answer, an expired
    certificate, lists of different lengths, and HTTP/2 streams
  Non-200 server responses propagate as errors
  429 responses trigger retries and succeed once the server recovers
  All 3 retries exhausted returns a "retries exhausted" error
  Five failed checks in a row open the circuit breaker, also when each one
    takes seconds of retries, and one successful request a minute later closes
    it again
  An answer that does not start or end within 10 seconds is an error
  Cancelled context fails Check() before the HTTP call reaches the server

The tests of the breaker and the slow answers run in a synctest bubble, where
time passes as soon as nothing else is left to do.
*/

package hibp

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sony/gobreaker/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	passwordEntry = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493"
	otherEntry    = "00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2"
)

var passwordResult = Result{Breached: true, Count: 3861493}

func hashList(entries int, last string) string {
	var list strings.Builder
	for i := range entries - 1 {
		list.WriteString(sha1Hash(strconv.Itoa(i))[5:] + ":0\r\n")
	}
	return list.String() + last
}

func clientFor(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	client := NewClient()
	client.baseURL = server.URL + "/range/"
	return client
}

func answers(bodies ...string) http.HandlerFunc {
	var calls atomic.Int32
	return func(w http.ResponseWriter, _ *http.Request) {
		call := min(int(calls.Add(1)), len(bodies))
		fmt.Fprint(w, bodies[call-1]) //nolint:errcheck
	}
}

func TestSha1Hash(t *testing.T) {
	t.Parallel()
	got := sha1Hash("password")
	assert.Equal(t,
		"5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8",
		got,
	)
}

func TestClientCheckBreached(t *testing.T) {
	t.Parallel()

	client := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/range/5BAA6", r.URL.Path)
		assert.Equal(t, "true", r.Header.Get("Add-Padding"))
		fmt.Fprint(w, hashList(800, passwordEntry)) //nolint:errcheck
	})

	result, err := client.Check(t.Context(), "password")
	require.NoError(t, err)
	assert.Equal(t, passwordResult, result)
}

func TestClientCheckClean(t *testing.T) {
	t.Parallel()

	client := clientFor(t, answers(hashList(800, otherEntry)))
	result, err := client.Check(t.Context(), "unique_password_not_in_breach")
	require.NoError(t, err)
	assert.False(t, result.Breached)
	assert.Equal(t, 0, result.Count)
}

func TestClientCachesResults(t *testing.T) {
	t.Parallel()

	client := clientFor(t, answers(
		hashList(800, passwordEntry), hashList(800, otherEntry),
	))
	for range 2 {
		result, err := client.Check(t.Context(), "password")
		require.NoError(t, err)
		assert.Equal(t, passwordResult, result)
	}
}

func TestClientRejectsTruncatedResponse(t *testing.T) {
	t.Parallel()

	body := hashList(900, passwordEntry) + "\r\n"

	tests := map[string]string{
		"before the matching line": body[:len(body)/2],
		"inside the breach count":  strings.TrimSuffix(body, "1493\r\n"),
	}

	for name, truncated := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answer := answers(truncated, body)
			server := httptest.NewServer(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Length", strconv.Itoa(len(body)))
					answer(w, r)
				}),
			)
			defer server.Close()

			client := NewClient()
			client.baseURL = server.URL + "/range/"

			_, err := client.Check(context.Background(), "password")
			require.Error(t, err)

			result, err := client.Check(context.Background(), "password")
			require.NoError(t, err)
			assert.Equal(t, passwordResult, result)
		})
	}
}

func TestClientRejectsWhatIsNotACompleteList(t *testing.T) {
	t.Parallel()

	first800 := hashList(800, otherEntry) + "\r\n"
	hash := passwordEntry[:36]

	tests := map[string]string{
		"a web page":                "<!DOCTYPE html>\n<title>Log in</title>\n",
		"a JSON message":            `{"message":"blocked by policy"}`,
		"nothing":                   "",
		"a blank line":              "\r\n",
		"799 entries":               hashList(799, passwordEntry),
		"cut inside a hash":         first800 + hash[:20],
		"cut before the count":      first800 + hash,
		"a count in words":          first800 + hash + "many",
		"a count of 40 digits":      first800 + hash + strings.Repeat("9", 40),
		"hashes of another length":  strings.Repeat(hash[8:]+"1\r\n", 900),
		"a web page after the list": first800 + passwordEntry + "\r\n</html>",
		"text after a count":        first800 + passwordEntry + " times",
		"text before a hash":        first800 + "SHA-1 " + passwordEntry,
		"a byte order mark first":   "\ufeff" + first800 + passwordEntry,
	}

	for name, answer := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := clientFor(t, answers(answer, first800+passwordEntry))
			result, err := client.Check(t.Context(), "password")
			require.Error(t, err)
			assert.Zero(t, result)

			result, err = client.Check(t.Context(), "password")
			require.NoError(t, err)
			assert.Equal(t, passwordResult, result)
		})
	}
}

func TestClientAcceptsEveryCompleteList(t *testing.T) {
	t.Parallel()

	for name, list := range map[string]string{
		"800 entries":             hashList(800, passwordEntry),
		"2,200 entries":           hashList(2200, passwordEntry),
		"a line break at the end": hashList(800, passwordEntry) + "\r\n",
		"lower case":              strings.ToLower(hashList(800, passwordEntry)),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := clientFor(t, answers(list))
			result, err := client.Check(t.Context(), "password")
			require.NoError(t, err)
			assert.Equal(t, passwordResult, result)

			result, err = client.Check(t.Context(), "not in the list")
			require.NoError(t, err)
			assert.Zero(t, result)
		})
	}
}

func TestClientOnlyTrustsAResponseWithAnEnd(t *testing.T) {
	t.Parallel()

	list := hashList(900, passwordEntry)
	length := fmt.Sprintf("Content-Length: %d\r\n", len(list))
	var compressed bytes.Buffer
	compressor := gzip.NewWriter(&compressed)
	_, err := compressor.Write([]byte(list))
	require.NoError(t, err)
	require.NoError(t, compressor.Close())

	tests := map[string]struct {
		header  string
		body    string
		trusted bool
	}{
		"a length": {length, list, true},
		"a length, and the connection closes": {
			"Connection: close\r\n" + length, list, true,
		},
		"a last chunk": {
			"Connection: close\r\nTransfer-Encoding: chunked\r\n",
			fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(list), list), true,
		},
		"the end of the compressed data": {
			"Content-Encoding: gzip\r\n", compressed.String(), true,
		},
		"compressed data that breaks off": {
			"Content-Encoding: gzip\r\n",
			compressed.String()[:compressed.Len()/2], false,
		},
		"only that the connection closes": {"", list, false},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			response := "HTTP/1.1 200 OK\r\n" + tc.header + "\r\n" + tc.body
			client := clientFor(t, answerAndHangUp(t, response))
			result, err := client.Check(t.Context(), "password")
			if tc.trusted {
				require.NoError(t, err)
				assert.Equal(t, passwordResult, result)
			} else {
				require.Error(t, err)
				assert.Zero(t, result)
			}
		})
	}
}

func http2ClientFor(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewUnstartedServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, 2, r.ProtoMajor)
			handler(w, r)
		}),
	)
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)

	client := NewClient()
	client.baseURL = server.URL + "/range/"
	client.transport = server.Client().Transport
	return client
}

func TestClientTrustsHTTP2WithoutALength(t *testing.T) {
	t.Parallel()

	client := http2ClientFor(t, answers(hashList(900, passwordEntry)))
	result, err := client.Check(t.Context(), "password")
	require.NoError(t, err)
	assert.Equal(t, passwordResult, result)
}

func answerAndHangUp(t *testing.T, response string) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if assert.NoError(t, err) {
			io.WriteString(conn, response) //nolint:errcheck
			conn.Close()                   //nolint:errcheck
		}
	}
}

func TestClientKnowsPaddingFromABreach(t *testing.T) {
	t.Parallel()

	padding := passwordEntry[:36] + "0"
	client := clientFor(t, answers(hashList(800, padding)))
	result, err := client.Check(t.Context(), "password")
	require.NoError(t, err)
	assert.Zero(t, result)
}

func TestClientCannotCheckTextInAnUnknownEncoding(t *testing.T) {
	t.Parallel()

	client := clientFor(t, func(http.ResponseWriter, *http.Request) {
		assert.Fail(t, "the hash of these bytes is not the one in the list")
	})
	_, err := client.Check(t.Context(), "Schl\xfcssel99")
	require.Error(t, err)
}

func TestClientDoesNotCallASecretWithAnEscapeClean(t *testing.T) {
	t.Parallel()

	secrets := []string{
		`Kr\u00e4uter7tee!x9`, `Kr\xe4uter7tee!x9`, `it\"s-s3cret`,
		`K&amp;R-1978-x9`, `Kr&#228;uter7tee!x9`, `s3cret%21word`,
		`s3cr$$et99word`, `s3cr%%et99word`, `it''s-s3cret`, `it""s-s3cret`,
		`s3cret-${ENV}-99`, `s3cret-$(ENV)-99`, `s3cret-{{ env }}-99`,
		`s3cret-#{Rails.env}-99`, `s3cret-%{env}-99`, `s3cret-%(env)s-99`,
		`s3cret-{env}-99`, `s3cret-<%= env %>-99`, `{s3cret;word}`,
		`Winter2024!&useSSL=false`, `Winter2024!;Server=db`,
		`Winter2024!,ssl=True`, `root123&ssl-mode=REQUIRED`,
		`Winter2024!,auth.database=shop`, `Winter2024!;Initial Catalog=app`,
		`Winter2024!&filter[name]=x`, `Winter2024!&$top=5`,
		`root123&amp`, `root123&quot`, `root123&#38`,
		"Pa`$`$w0rd2024", "S3cure`$Pass9", "Winter$YEAR-Rain", "Winter$YEAR",
		"Winter$env:YEAR-Rain", "Winter%YEAR%-Rain", "Winter2024!&&make",
		"Winter2024!**", "Winter2024!”", "‘Winter2024!’", "Winter2024!»",
		"Winter2024!\u00a0", "Winter2024!\u200b", "\ufeffWinter2024!",
		"https://bob:Winter2024!@acme.io",
		`" + "s3cret-word" + "`, `'.'s3cret-word'.'`,
		`it'"'"'s-s3cret`, `s3cret-word'"$x`, `s3cret-word"'x'`,
	}

	unlisted := clientFor(t, answers(hashList(800, otherEntry)))
	for _, secret := range secrets {
		result, err := unlisted.Check(t.Context(), secret)
		require.Error(t, err, secret)
		assert.Zero(t, result, secret)

		entry := sha1Hash(secret)[5:] + ":7"
		listed := clientFor(t, answers(hashList(800, entry)))
		result, err = listed.Check(t.Context(), secret)
		require.NoError(t, err, secret)
		assert.Equal(t, Result{Breached: true, Count: 7}, result, secret)
	}

	for _, secret := range []string{
		"100%s3cret", "R&D-s3cret;&co", "s3cr$et99word", `it's-"s3cret"`,
		"s3cr{et99word", "s3cr}et{99word", "s3cr<et>99=word&",
		"s3cr$ETword99", "s3cr%ET99word", "s3cret99word`",
		"s3cret99word*", "s3c**ret99word", "sécrét 99 wörd",
		"s3cret!99:word", "s3cret:99word123", "12:34:56:78", "s3cret99word:",
		"https://acme.io/s3cret-99", "s3cret://99word",
	} {
		result, err := unlisted.Check(t.Context(), secret)
		require.NoError(t, err, secret)
		assert.Zero(t, result, secret)
	}
}

func TestClientCannotTellAUserNameFromTheStartOfAPassword(t *testing.T) {
	t.Parallel()

	for _, secret := range []string{
		"bob:hunter2", "bob.smith@acme.io:hunter2", "Winter:hunter2",
	} {
		for listed, want := range map[string]struct {
			result Result
			err    error
		}{
			secret:       {Result{Breached: true, Count: 7}, nil},
			"hunter2":    {Result{}, ErrUnclear},
			"Winter2024": {Result{}, nil},
		} {
			client := clientFor(t, answers(
				hashList(800, sha1Hash(listed)[5:]+":7"),
			))
			result, err := client.Check(t.Context(), secret)
			require.ErrorIs(t, err, want.err, secret+" "+listed)
			assert.Equal(t, want.result, result, secret+" "+listed)
		}
	}

	var asked atomic.Int32
	broken := clientFor(t, func(w http.ResponseWriter, _ *http.Request) {
		if asked.Add(1) > 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, hashList(800, otherEntry)) //nolint:errcheck
	})
	_, err := broken.Check(t.Context(), "bob:hunter2")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "503")
}

func TestClientLeavesALongTextBehindAUserNameToTheCaller(t *testing.T) {
	t.Parallel()

	client := clientFor(t, answers(
		hashList(800, sha1Hash("hunter22")[5:]+":7"),
	))
	result, err := client.Check(t.Context(), "bob:hunter22")
	require.NoError(t, err)
	assert.Equal(t, Result{}, result)
}

func TestClientLooksUpBothReadingsOfABase64Text(t *testing.T) {
	t.Parallel()

	breach := Result{Breached: true, Count: 7}
	for name, text := range map[string]string{
		"a password":               "Winter2024!",
		"one without padding":      "Winter2024!!",
		"one with a line break":    "Winter2024!\n",
		"one that is not in ASCII": "Kräuter7tee!",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			encoded := base64.StdEncoding.EncodeToString([]byte(text))
			for _, reading := range []string{encoded, strings.TrimSpace(text)} {
				entry := sha1Hash(reading)[5:] + ":7"
				listed := clientFor(t, answers(hashList(800, entry)))
				result, err := listed.Check(t.Context(), encoded)
				require.NoError(t, err, reading)
				assert.Equal(t, breach, result, reading)
			}

			unlisted := clientFor(t, answers(hashList(800, otherEntry)))
			result, err := unlisted.Check(t.Context(), encoded)
			require.NoError(t, err)
			assert.Zero(t, result)
		})
	}
}

func TestClientLooksUpOtherTextsOnce(t *testing.T) {
	t.Parallel()

	for _, secret := range []string{
		"xK9mP2vL5nQ8jR3t",
		"V2ludGVyMjAyNCE",
		base64.StdEncoding.EncodeToString([]byte("\x00\x01\x02\x03\x04")),
		base64.StdEncoding.EncodeToString([]byte("Schl\xfcssel99")),
	} {
		var requests atomic.Int32
		client := clientFor(t, func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			fmt.Fprint(w, hashList(800, otherEntry)) //nolint:errcheck
		})
		result, err := client.Check(t.Context(), secret)
		require.NoError(t, err, secret)
		assert.Zero(t, result, secret)
		assert.EqualValues(t, 1, requests.Load(), secret)
	}
}

func TestClientFollowsNoRedirect(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32
	client := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		fmt.Fprint(w, hashList(800, passwordEntry)) //nolint:errcheck
	})

	_, err := client.Check(t.Context(), "password")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "status: 302")
	assert.EqualValues(t, 1, requests.Load())
}

func TestClientKeepsTheHashPrefixOutOfItsErrors(t *testing.T) {
	t.Parallel()

	prefix := sha1Hash("password")[:5]
	address := "/range/" + prefix

	for name, response := range map[string]string{
		"a redirect to nowhere": "HTTP/1.1 302 Found\r\n" +
			"Location: https://login.test/%zz?" + address + "\r\n\r\n",
		"a status that is no number": "HTTP/1.1 " + address + "\r\n\r\n",
		"a header without a name":    "HTTP/1.1 200 OK\r\n" + address + "\r\n\r\n",
		"no headers, in lower case":  strings.ToLower(address) + "\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := clientFor(t, answerAndHangUp(t, response))
			_, err := client.Check(t.Context(), "password")
			require.Error(t, err)
			assert.NotContains(t, strings.ToUpper(err.Error()), prefix)
		})
	}
}

func assertSameReason(t *testing.T, client *Client, want string) {
	t.Helper()
	for i := range maxFailures - 1 {
		_, err := client.Check(t.Context(), strconv.Itoa(i))
		assert.EqualError(t, err, want)
	}
}

func TestClientGivesTheSameReasonForEveryBrokenConnection(t *testing.T) {
	t.Parallel()

	port := 50_000
	client := NewClient()
	client.transport = transportFunc(
		func(*http.Request) (*http.Response, error) {
			port++
			return nil, &net.OpError{
				Op: "read", Net: "tcp",
				Source: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 10), Port: port},
				Addr:   &net.TCPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 443},
				Err:    errors.New("connection reset by peer"),
			}
		},
	)
	assertSameReason(t, client,
		"HIBP request: read tcp 192.0.2.20:443: connection reset by peer")
}

func TestClientGivesTheSameReasonForEveryExpiredCertificate(t *testing.T) {
	t.Parallel()

	expired := time.Date(2024, 1, 31, 0, 0, 0, 0, time.UTC)
	certificate := &x509.Certificate{Raw: []byte{0}, NotAfter: expired}
	now := expired
	client := NewClient()
	client.transport = transportFunc(
		func(*http.Request) (*http.Response, error) {
			now = now.Add(time.Second)
			_, err := certificate.Verify(x509.VerifyOptions{
				Roots: x509.NewCertPool(), CurrentTime: now,
			})
			return nil, err
		},
	)
	assertSameReason(t, client, "HIBP request: x509: certificate has expired "+
		"or is not yet valid: current time is after 2024-01-31T00:00:00Z")
}

func TestClientGivesTheSameReasonForEveryIncompleteAnswer(t *testing.T) {
	t.Parallel()

	list := hashList(900, passwordEntry)
	const incomplete = "HIBP response: " +
		"not a complete list, which has at least 800 hashes"

	for name, tc := range map[string]struct {
		cut  func(call int) string
		size int
		want string
	}{
		"the connection breaks inside a line": {
			func(call int) string { return list[:len(list)/2+7*call] },
			len(list), "read HIBP response: unexpected EOF",
		},
		"the list ends inside a line": {
			func(call int) string { return list[:len(list)-39*call-1] },
			0, incomplete,
		},
		"the list is too short": {
			func(call int) string { return hashList(700+call, otherEntry) },
			0, incomplete,
		},
		"nothing": {func(int) string { return "" }, 0, incomplete},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var calls atomic.Int32
			client := clientFor(t,
				func(w http.ResponseWriter, _ *http.Request) {
					answer := tc.cut(int(calls.Add(1)))
					size := cmp.Or(tc.size, len(answer))
					w.Header().Set("Content-Length", strconv.Itoa(size))
					fmt.Fprint(w, answer) //nolint:errcheck
				},
			)
			assertSameReason(t, client, tc.want)
		})
	}
}

func TestClientGivesTheSameReasonForEveryAbortedHTTP2Stream(t *testing.T) {
	t.Parallel()

	client := http2ClientFor(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, hashList(900, passwordEntry)) //nolint:errcheck
		assert.NoError(t, http.NewResponseController(w).Flush())
		panic(http.ErrAbortHandler)
	})
	assertSameReason(t, client, "read HIBP response: "+
		"stream error: INTERNAL_ERROR; received from peer")
}

func TestClientHandlesServerError(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}),
	)
	defer server.Close()

	client := NewClient()
	client.baseURL = server.URL + "/range/"

	_, err := client.Check(context.Background(), "test")
	assert.Error(t, err)
}

func TestClientRetries429(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	client := clientFor(t, func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) < 3 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(w, hashList(800, passwordEntry)) //nolint:errcheck
	})

	result, err := client.Check(t.Context(), "password")
	require.NoError(t, err)
	assert.Equal(t, passwordResult, result)
	assert.EqualValues(t, 3, attempts.Load())
}

func TestClientRetries429Exhausted(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
		}),
	)
	defer server.Close()

	client := NewClient()
	client.baseURL = server.URL + "/range/"

	_, err := client.Check(context.Background(), "always429")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "retries exhausted")
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type endlessBody struct{ context.Context }

func (b endlessBody) Read([]byte) (int, error) {
	<-b.Done()
	return 0, b.Err()
}

func TestClientGivesUpOnASlowAnswer(t *testing.T) {
	t.Parallel()

	for name, transport := range map[string]transportFunc{
		"none at all": func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		},
		"one without an end": func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(endlessBody{r.Context()}),
			}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				client := NewClient()
				client.transport = transport
				start := time.Now()
				_, err := client.Check(t.Context(), "password")
				require.ErrorIs(t, err, context.DeadlineExceeded)
				assert.Equal(t, requestTimeout, time.Since(start))
			})
		})
	}
}

func TestClientStopsAskingAfterFiveFailedChecks(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		status           int
		requestsPerCheck int
	}{
		"server error": {http.StatusInternalServerError, 1},
		"rate limited": {http.StatusTooManyRequests, maxRetries},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				status, requests := tc.status, 0
				client := NewClient()
				client.transport = transportFunc(
					func(*http.Request) (*http.Response, error) {
						time.Sleep(100 * time.Millisecond)
						requests++
						list := strings.NewReader(hashList(800, passwordEntry))
						return &http.Response{
							StatusCode: status, Body: io.NopCloser(list),
						}, nil
					},
				)
				checks := 0
				check := func() error {
					checks++
					_, err := client.Check(t.Context(), strconv.Itoa(checks))
					return err
				}

				for range 5 {
					require.Error(t, check())
				}
				require.Equal(t, 5*tc.requestsPerCheck, requests)
				for range 20 {
					require.ErrorIs(t, check(), gobreaker.ErrOpenState)
				}
				require.Equal(t, 5*tc.requestsPerCheck, requests)

				time.Sleep(openFor + time.Second)
				require.NotErrorIs(t, check(), gobreaker.ErrOpenState)
				require.ErrorIs(t, check(), gobreaker.ErrOpenState)
				require.Equal(t, 6*tc.requestsPerCheck, requests)

				time.Sleep(openFor + time.Second)
				status = http.StatusOK
				require.NoError(t, check())
				status = tc.status
				for range 5 {
					require.NotErrorIs(t, check(), gobreaker.ErrOpenState)
				}
				require.ErrorIs(t, check(), gobreaker.ErrOpenState)
			})
		})
	}
}

func TestClientContextCancellation(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "AAAA0:1\n") //nolint:errcheck
		}),
	)
	defer server.Close()

	client := NewClient()
	client.baseURL = server.URL + "/range/"

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := client.Check(ctx, "test")
	assert.Error(t, err)
}
