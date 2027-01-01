/*
©AngelaMos | 2026
client.go

Have I Been Pwned API client with caching, circuit breaker, and rate limiting

Checks whether a secret appears in known data breaches using the HIBP
k-anonymity range API. Only the SHA-1 hash prefix is sent; the suffix is
compared locally. Results are cached in a 10k-entry LRU. A token-bucket rate
limiter enforces one request per 200ms with burst 5. After a 429 response the
client asks again, up to 3 times in all, 2 and 4 seconds apart.

A circuit breaker opens after 5 failed checks in a row and lets one request
through a minute later. It has no Interval, which would clear the count of
failures on a schedule: checks that run into the rate limit take 6 seconds
each, so a count that is cleared twice a minute never gets to 5.

A proxy or a login page can answer in place of the API, with status 200 as well.
So an answer only counts if every line of it is a hash and a count, and if there
are at least minEntries of them, which is what the API promises for a request
with Add-Padding. Entries that were added as padding have the count 0.

A match only counts once the response was read to its end. The scanner hands
out the last line of a response that was cut short like any other, so its
breach count can be missing digits. A response without a length ends when the
connection does, for whatever reason, and nobody can tell if that is all of it.

The API lists the hashes of passwords in UTF-8. In another encoding a password
has another hash, so Check does not even ask. The hash is another one as well if
the file does not write the password as it is: JSON and XML escape characters,
YAML doubles a quote, INI files a %, and Docker Compose a $, which starts a
variable there. Or the text has more in it than the password, such as the next
parameter of a URL or a connection string. But what looks like that can be part
of the password. So Check looks it up as it is written. A match counts, and no
match is an error.

A Kubernetes Secret has its values in Base64. If a text can be decoded to
another one, Check looks up both. One of them is the password, so there no match
is an answer.

The address of a request ends in the hash prefix, which is for the API and
nobody else. A redirect would pass the address on in the Referer header, so the
requests go to a transport, which follows none, and not to an http.Client. An
error page can repeat the address, and net/http quotes what it cannot read of an
answer. So hide takes the prefix out of every error. What arrives on an idle
connection is logged on stderr by net/http itself, so the transport keeps none.
That costs nothing with HTTP/2, where requests share a connection all the same.

Callers count the failures that have the same reason, so an error must not have
anything in it that is new for each request. The errors of this file do not say
how long an incomplete list was. From those of net/http, hide takes out the port
on this side of a connection, the time, and the number of an HTTP/2 stream.

Key exports:
  Client - HTTP client wiring together cache, circuit breaker, and rate limiter
  NewClient - creates a Client with all defaults configured
  Result - breach outcome (Breached bool, Count int)

Connects to:
  cli/scan.go - creates a Client and calls Check() on the passwords it found
*/

package hibp

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/sony/gobreaker/v2"
	"golang.org/x/time/rate"
)

type Result struct {
	Breached bool
	Count    int
}

type Client struct {
	transport http.RoundTripper
	baseURL   string
	cache     *lru.Cache[string, Result]
	breaker   *gobreaker.CircuitBreaker[Result]
	limiter   *rate.Limiter
}

func NewClient() *Client {
	cache, err := lru.New[string, Result](10000)
	if err != nil {
		panic(fmt.Errorf("create HIBP cache: %w", err))
	}

	breaker := gobreaker.NewCircuitBreaker[Result](
		gobreaker.Settings{
			Name:        "hibp",
			MaxRequests: 1,
			Timeout:     openFor,
			ReadyToTrip: func(
				counts gobreaker.Counts,
			) bool {
				return counts.ConsecutiveFailures >= maxFailures
			},
		},
	)

	return &Client{
		transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			MaxIdleConnsPerHost: noIdleConns,
		},
		baseURL: "https://api.pwnedpasswords.com/range/",
		cache:   cache,
		breaker: breaker,
		limiter: rate.NewLimiter(rate.Every(200*time.Millisecond), 5),
	}
}

const (
	maxRetries     = 3
	maxFailures    = 5
	openFor        = 60 * time.Second
	requestTimeout = 10 * time.Second
	noIdleConns    = -1
	minEntries     = 800
	hiddenPrefix   = "*****"
)

var (
	errNoList = errors.New(
		"HIBP response: line 1 is not a hash and a count",
	)
	errIncomplete = fmt.Errorf(
		"HIBP response: not a complete list, which has at least %d hashes",
		minEntries,
	)
	ErrUnclear = errors.New(
		"HIBP does not list the secret as it is written, but it has an " +
			"escape, a variable, a second parameter, a user name, or " +
			"formatting in it, such as &amp;, ${NAME}, &lang=en, bob:, or **",
	)

	entryPattern  = regexp.MustCompile(`^([0-9A-Fa-f]{35}):([0-9]+)$`)
	escapePattern = regexp.MustCompile(
		`\\|&(?:#?\w+;|(?:amp|lt|gt|quot|apos|#\w+)$)|[&;,][^&;,=]+=|&&|` +
			`%(?:[%(]|[0-9A-Fa-f]{2}|[A-Z_][A-Z0-9_]{2,}%)|` +
			`\$(?:[$(]|env:|[A-Z_][A-Z0-9_]{2,})|\{.+\}|<%|['"]{2}|` + "`\\S|" +
			`["'] ?[+.] ?["']|\*\*$|[“”„‘’«»]|://[^\s/]*@`,
	)
	shortBehindUser = regexp.MustCompile(`^[\w.\-@]+:([^:]{1,7})$`)
	perRequest      = regexp.MustCompile(
		`\S+->|( current time) \S+| (?:stream ID |LastStreamID=)\d+[;,]`,
	)
)

func (c *Client) Check(
	ctx context.Context, secret string,
) (Result, error) {
	if !utf8.ValidString(secret) {
		return Result{}, errors.New(
			"HIBP lists the hashes of UTF-8 text, which the secret is not",
		)
	}

	result, err := c.lookUp(ctx, sha1Hash(secret))
	if err != nil || result.Breached {
		return result, err
	}
	if text := fromBase64(secret); text != "" {
		return c.Check(ctx, text)
	}
	if escapePattern.MatchString(secret) ||
		strings.ContainsFunc(secret, isInvisible) {
		return Result{}, ErrUnclear
	}
	if login := shortBehindUser.FindStringSubmatch(secret); login != nil {
		part, err := c.lookUp(ctx, sha1Hash(login[1]))
		if err != nil {
			return Result{}, err
		}
		if part.Breached {
			return Result{}, ErrUnclear
		}
	}
	return result, nil
}

func fromBase64(secret string) string {
	data, err := base64.StdEncoding.DecodeString(secret)
	text := strings.TrimRight(string(data), "\r\n")
	if err != nil || !utf8.ValidString(text) ||
		strings.ContainsFunc(text, isInvisible) {
		return ""
	}
	return text
}

func isInvisible(r rune) bool {
	return !unicode.IsPrint(r)
}

func (c *Client) lookUp(ctx context.Context, hash string) (Result, error) {
	if cached, ok := c.cache.Get(hash); ok {
		return cached, nil
	}

	if err := c.limiter.Wait(ctx); err != nil {
		return Result{}, fmt.Errorf("rate limit: %w", err)
	}

	prefix, suffix := hash[:5], hash[5:]
	result, err := c.breaker.Execute(func() (Result, error) {
		return c.queryAPI(ctx, prefix, suffix)
	})
	if err != nil {
		return Result{}, hide(prefix, err)
	}

	c.cache.Add(hash, result)
	return result, nil
}

func hide(prefix string, err error) error {
	text := strings.NewReplacer(
		prefix, hiddenPrefix, strings.ToLower(prefix), hiddenPrefix,
	).Replace(perRequest.ReplaceAllString(err.Error(), "$1"))
	if text == err.Error() {
		return err
	}
	return errors.New(text)
}

func (c *Client) queryAPI(
	ctx context.Context, prefix, suffix string,
) (Result, error) {
	endpoint := c.baseURL + prefix

	for attempt := range maxRetries {
		if attempt > 0 {
			backoff := time.Duration(attempt) * 2 * time.Second
			select {
			case <-ctx.Done():
				return Result{}, ctx.Err()
			case <-time.After(backoff):
			}
		}

		result, retry, err := c.doQuery(ctx, endpoint, suffix)
		if !retry {
			return result, err
		}
	}

	return Result{}, fmt.Errorf("HIBP API: retries exhausted (429)")
}

func (c *Client) doQuery(
	ctx context.Context, endpoint, suffix string,
) (Result, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(
		ctx, http.MethodGet, endpoint, nil,
	)
	if err != nil {
		return Result{}, false,
			fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("User-Agent", "portia-secrets-scanner/1.0")
	req.Header.Set("Add-Padding", "true")

	resp, err := c.transport.RoundTrip(req)
	if err != nil {
		return Result{}, false,
			fmt.Errorf("HIBP request: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode == http.StatusTooManyRequests {
		return Result{}, true, nil
	}

	if resp.StatusCode != http.StatusOK {
		return Result{}, false, fmt.Errorf(
			"HIBP API status: %d", resp.StatusCode,
		)
	}
	if endsWithConnection(resp) {
		return Result{}, false, errors.New(
			"HIBP response has no length, so it could be cut short",
		)
	}

	result, err := findHash(resp.Body, suffix)
	return result, false, err
}

func endsWithConnection(resp *http.Response) bool {
	return resp.Close && resp.ContentLength < 0 &&
		len(resp.TransferEncoding) == 0 && !resp.Uncompressed
}

func findHash(list io.Reader, suffix string) (Result, error) {
	var result Result
	entries := 0
	scanner := bufio.NewScanner(list)
	for scanner.Scan() {
		entry := entryPattern.FindStringSubmatch(scanner.Text())
		if entry == nil {
			if !scanner.Scan() && scanner.Err() != nil {
				break
			}
			if entries == 0 {
				return Result{}, errNoList
			}
			return Result{}, errIncomplete
		}
		entries++
		if !strings.EqualFold(entry[1], suffix) {
			continue
		}
		count, err := strconv.Atoi(entry[2])
		if err != nil {
			return Result{}, fmt.Errorf("parse breach count: %w", err)
		}
		result = Result{Breached: count > 0, Count: count}
	}
	if err := scanner.Err(); err != nil {
		return Result{}, fmt.Errorf("read HIBP response: %w", err)
	}
	if entries < minEntries {
		return Result{}, errIncomplete
	}
	return result, nil
}

func sha1Hash(s string) string {
	h := sha1.New()
	h.Write([]byte(s))
	return fmt.Sprintf("%X", h.Sum(nil))
}
