/*
©AngelaMos | 2026
client_test.go

Tests for the ransomware.live client, against a local server with a feed

Most of the feeds are put together from entry(), victimPage() and feed(). The ID
of a victim is compared with a fixed value, because with other IDs every stored
victim would be announced again. The victims in testdata/rss.xml are invented,
because the terms of ransomware.live forbid publishing its data in a file.

Tests:
  The victims of testdata/rss.xml are read with their time and their country
  A description that is not valid XML holds up no other entry
  Entries without a victim, a group, a time or a country are left out
  A refused request is not repeated
  The link is read in every spelling of base64
  The ID depends on the victim, the group and the second, not on the country

Connects to:
  client.go - the code under test
  collector_test.go - uses entry(), victimPage() and feed() as well
*/

package ransomware_test

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ransomware"
)

func fetch(t *testing.T, feed string) ([]ransomware.Victim, error) {
	t.Helper()
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "/rss.xml", r.URL.Path)
			_, _ = w.Write([]byte(feed))
		}),
	)
	defer srv.Close()
	return ransomware.NewClient(ransomware.ClientConfig{BaseURL: srv.URL}).
		FetchRecent(t.Context())
}

func entry(link, published string) string {
	return fmt.Sprintf(`<item><link>%s</link><category>US</category>
		<pubDate>%s</pubDate></item>`, link, published)
}

func feed(entries ...string) string {
	return "<rss><channel>" + strings.Join(entries, "") + "</channel></rss>"
}

func victimPage(id string) string {
	return "https://www.ransomware.live/id/" +
		base64.StdEncoding.EncodeToString([]byte(id))
}

func TestClient_ReadsTheVictimsOfTheFeed(t *testing.T) {
	recorded, err := os.ReadFile("testdata/rss.xml")
	require.NoError(t, err)
	victims, err := fetch(t, string(recorded))
	require.NoError(t, err)
	require.Equal(t, []ransomware.Victim{
		{
			PostTitle:  "Example Clinic",
			GroupName:  "qilin",
			Discovered: time.Date(2026, 12, 26, 14, 13, 16, 0, time.UTC),
			Country:    "US",
		},
		{
			PostTitle:  "Beispiel Großhandel",
			GroupName:  "Exodus",
			Discovered: time.Date(2026, 12, 26, 13, 38, 3, 0, time.UTC),
			Country:    "MX",
		},
		{
			PostTitle:  "Example & Sons",
			GroupName:  "everest",
			Discovered: time.Date(2026, 12, 24, 3, 35, 28, 0, time.UTC),
		},
	}, victims)
}

func TestClient_ADescriptionThatIsNoXMLHoldsUpNobody(t *testing.T) {
	const published = "Sat, 26 Dec 2026 14:13:16 +0000"
	describedAs := func(victim, description string) string {
		return strings.Replace(entry(victimPage(victim+"@qilin"), published),
			"<category>",
			"<description>"+description+"</description><category>", 1)
	}
	for name, description := range map[string]string{
		"a control character":      "their\x0bfiles",
		"a cut character":          "their files\xc3",
		"no character at all":      "their\uffff files",
		"an entity of HTML":        "their&nbsp;files",
		"a bare ampersand":         "files & folders",
		"a tag that nobody closes": "their<br>files",
	} {
		t.Run(name, func(t *testing.T) {
			victims, err := fetch(t, feed(
				describedAs("Acme", description),
				describedAs("Example", "files"),
			))
			require.NoError(t, err)
			require.Len(t, victims, 2)
			require.Equal(t, "Acme", victims[0].PostTitle)
			require.Equal(t, "Example", victims[1].PostTitle)
		})
	}

	victims, err := fetch(t, feed(
		describedAs("Acme", "their &#11; files"),
		describedAs("Example", "files"),
	))
	require.NoError(t, err)
	require.Len(t, victims, 1)
	require.Equal(t, "Example", victims[0].PostTitle)
}

func TestClient_SkipsEntriesWithoutAVictimTimeOrCountry(t *testing.T) {
	const published = "Sat, 26 Dec 2026 14:13:16 +0000"
	unusable := []string{
		strings.ReplaceAll(entry(victimPage("Acme@qilin"), published),
			"category>", "region>"),
		entry(victimPage("Acme"), published),
		entry(victimPage("@qilin"), published),
		entry(victimPage("Acme@"), published),
		entry(victimPage("Acme\x00@qilin"), published),
		entry(victimPage("Acme\xff@qilin"), published),
		entry("https://www.ransomware.live/id/%zz", published),
		entry("https://www.ransomware.live/group/qilin", published),
		entry(victimPage("Acme@qilin"), "yesterday"),
	}
	usable := entry(victimPage("a@b.example@qilin"), published)

	victims, err := fetch(t, feed(append(unusable, usable)...))
	require.NoError(t, err)
	require.Len(t, victims, 1)
	require.Equal(t, "a@b.example", victims[0].PostTitle)
	require.Equal(t, "qilin", victims[0].GroupName)

	for _, answer := range []string{
		feed(unusable...), feed(), "<!DOCTYPE html><html></html>", "[]",
	} {
		_, err := fetch(t, answer)
		require.Error(t, err, answer)
	}
}

func TestClient_AsksOnce(t *testing.T) {
	for _, status := range []int{
		http.StatusForbidden,
		http.StatusTooManyRequests,
		http.StatusBadGateway,
	} {
		var requests atomic.Int32
		srv := httptest.NewServer(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if requests.Add(1) == 1 {
					w.WriteHeader(status)
				}
			}),
		)
		_, err := ransomware.NewClient(
			ransomware.ClientConfig{BaseURL: srv.URL}).FetchRecent(t.Context())
		srv.Close()
		require.ErrorContains(t, err, "fetch ransomware feed")
		require.EqualValues(t, 1, requests.Load(), status)
	}
}

func TestClient_ReadsEverySpellingOfBase64(t *testing.T) {
	const name, group = "Is? 株式会社", "qilin"
	id := []byte(name + "@" + group)
	for _, page := range []string{
		base64.StdEncoding.EncodeToString(id),
		base64.RawStdEncoding.EncodeToString(id),
		base64.RawURLEncoding.EncodeToString(id),
		strings.NewReplacer("/", "%2F", "+", "%2B").Replace(
			base64.StdEncoding.EncodeToString(id)),
	} {
		victims, err := fetch(t, feed(
			entry("https://www.ransomware.live/id/"+page,
				"Sat, 26 Dec 2026 14:13:16 +0000")))
		require.NoError(t, err, page)
		require.Equal(t, name, victims[0].PostTitle, page)
		require.Equal(t, group, victims[0].GroupName, page)
	}
}

func TestVictim_IDDependsOnVictimGroupAndSecond(t *testing.T) {
	victim := ransomware.Victim{
		PostTitle:  "Acme",
		GroupName:  "lockbit",
		Discovered: time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC),
	}
	id := victim.ID()
	require.Equal(t, "6258d9c32dfbfc718aabda7d9742a52e", id,
		"with other ids, every stored victim would be announced again")

	victim.Discovered = victim.Discovered.Add(191 * time.Millisecond).
		In(time.FixedZone("", 3600))
	victim.Country = "US"
	require.Equal(t, id, victim.ID())

	for _, other := range []ransomware.Victim{
		{PostTitle: "Acme2", GroupName: "lockbit"},
		{PostTitle: "Acme", GroupName: "play"},
	} {
		other.Discovered = victim.Discovered
		require.NotEqual(t, id, other.ID())
	}
}
