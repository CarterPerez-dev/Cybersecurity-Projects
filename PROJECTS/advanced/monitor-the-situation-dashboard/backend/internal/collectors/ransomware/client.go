/*
©AngelaMos | 2026
client.go

Client for the RSS feed of ransomware.live

FetchRecent asks once and reads the entries one by one, so a broken one does not
hold up the others. The names of the victim and the group come from the link,
which ends in victim@group as base64. An entry without a victim, a group, a time
or a country is left out, and a feed without any other is an error.

Key exports:
  Client, NewClient, ClientConfig - Fetches the feed
  Victim - As it is stored and sent, with an ID() of name, group and time

Connects to:
  collector.go - calls FetchRecent() through Fetcher
  repo.go - stores a Victim under its ID
  handler.go (snapshot) - cuts the last event down to the fields of Victim
  client.go (httpx) - limits the requests
*/

package ransomware

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/time/rate"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/httpx"
)

const (
	defaultRansomBaseURL    = "https://www.ransomware.live"
	pathFeed                = "/rss.xml"
	victimPagePath          = "/id/"
	countryCodeLen          = 2
	defaultRansomRate       = time.Second
	defaultRansomBudget     = 5
	defaultRansomBreakerWin = 60 * time.Second
	maxFeedBytes            = 8 << 20
	idHashBytes             = 16
)

var entryPattern = regexp.MustCompile(`(?s)<item(?:\s[^>]*)?>.*?</item>`)

type ClientConfig struct {
	BaseURL string
}

type Client struct {
	hx *httpx.Client
}

func NewClient(cfg ClientConfig) *Client {
	if cfg.BaseURL == "" {
		cfg.BaseURL = defaultRansomBaseURL
	}
	return &Client{
		hx: httpx.New(httpx.Config{
			Name:                     "ransomware",
			BaseURL:                  cfg.BaseURL,
			Rate:                     rate.Every(defaultRansomRate),
			Burst:                    1,
			ConsecutiveFailureBudget: defaultRansomBudget,
			BreakerTimeout:           defaultRansomBreakerWin,
			MaxRetryElapsed:          httpx.OneAttempt,
		}),
	}
}

// Victim is all that leaves the backend about a victim, because the terms of
// ransomware.live forbid passing on its records. Add only what the page shows.
type Victim struct {
	PostTitle  string    `json:"post_title"        db:"post_title"`
	GroupName  string    `json:"group_name"        db:"group_name"`
	Discovered time.Time `json:"discovered"        db:"discovered_at"`
	Country    string    `json:"country,omitempty" db:"country"`
}

func (v Victim) ID() string {
	h := sha256.Sum256(
		[]byte(
			v.PostTitle + "|" + v.GroupName + "|" + v.Discovered.UTC().
				Format(time.RFC3339),
		),
	)
	return hex.EncodeToString(h[:idHashBytes])
}

type feedEntry struct {
	Link      string `xml:"link"`
	Country   string `xml:"category"`
	Published string `xml:"pubDate"`
}

func (c *Client) FetchRecent(ctx context.Context) ([]Victim, error) {
	body, err := c.hx.GetBytes(ctx, pathFeed, nil, maxFeedBytes)
	if err != nil {
		return nil, fmt.Errorf("fetch ransomware feed: %w", err)
	}
	entries := entryPattern.FindAll(withoutForbiddenCharacters(body), -1)
	victims := make([]Victim, 0, len(entries))
	for _, entry := range entries {
		victim, err := readEntry(entry)
		if err != nil {
			slog.Warn("ransomware entry skipped",
				"entry", fmt.Sprintf("%.200s", entry), "err", err)
			continue
		}
		victims = append(victims, victim)
	}
	if len(victims) == 0 {
		return nil, fmt.Errorf(
			"ransomware feed: no victim in %d entries", len(entries))
	}
	return victims, nil
}

func withoutForbiddenCharacters(body []byte) []byte {
	return bytes.Map(func(r rune) rune {
		isAllowed := r == '\t' || r == '\n' || r == '\r' ||
			r >= ' ' && r != '\uFFFE' && r != '\uFFFF'
		if !isAllowed {
			return -1
		}
		return r
	}, bytes.ToValidUTF8(body, nil))
}

func readEntry(text []byte) (Victim, error) {
	decoder := xml.NewDecoder(bytes.NewReader(text))
	decoder.Strict = false
	var entry feedEntry
	if err := decoder.Decode(&entry); err != nil {
		return Victim{}, err
	}
	return entry.victim()
}

func (e feedEntry) victim() (Victim, error) {
	name, group, err := splitVictimPage(e.Link)
	if err != nil {
		return Victim{}, err
	}
	discovered, err := mail.ParseDate(e.Published)
	if err != nil {
		return Victim{}, err
	}
	if e.Country == "" {
		return Victim{}, errors.New("no country")
	}
	victim := Victim{
		PostTitle: name, GroupName: group, Discovered: discovered.UTC(),
	}
	if len(e.Country) == countryCodeLen {
		victim.Country = e.Country
	}
	return victim, nil
}

func splitVictimPage(link string) (victim, group string, err error) {
	_, id, _ := strings.Cut(link, victimPagePath)
	id, err = url.PathUnescape(id)
	if err != nil {
		return "", "", err
	}
	id = strings.NewReplacer("-", "+", "_", "/", "=", "").Replace(id)
	text, err := base64.RawStdEncoding.DecodeString(id)
	if err != nil {
		return "", "", err
	}
	at := bytes.LastIndexByte(text, '@')
	if at < 1 || at == len(text)-1 {
		return "", "", fmt.Errorf("no victim and group in %q", text)
	}
	if !utf8.Valid(text) || bytes.IndexByte(text, 0) >= 0 {
		return "", "", fmt.Errorf("%q is not text", text)
	}
	return string(text[:at]), string(text[at+1:]), nil
}
