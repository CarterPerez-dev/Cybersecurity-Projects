/*
©AngelaMos | 2026
parser_test.go

Tests for reading headlines out of the answers of Wikipedia

Tests:
  Every headline on two recorded pages is found, with its article
  The article is the one in bold, and an item without a bold link is skipped
  An answer with an error, without a revision or without JSON is an error

Connects to:
  parser.go - the code under test
  collector_test.go - uses readPage() as well
*/

package wikipedia_test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/wikipedia"
)

func readPage(t *testing.T, name string) wikipedia.Response {
	t.Helper()
	body, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	page, err := wikipedia.DecodeResponse(body)
	require.NoError(t, err)
	return page
}

func TestParser_ReadsEveryHeadlineAndItsArticle(t *testing.T) {
	for name, want := range map[string]struct {
		revision int64
		entries  []wikipedia.ITNEntry
	}{
		"itn_response.json": {1352110642, []wikipedia.ITNEntry{
			{
				Text: "A train crash near Jakarta, Indonesia, kills at least " +
					"16 people and injures 91 others.",
				ArticleSlug: "2026_Bekasi_train_crash",
			},
			{
				Text: "In the London Marathon, Sabastian Sawe (pictured) and " +
					"Tigst Assefa win the men's and women's races, both " +
					"setting world record times.",
				ArticleSlug: "2026_London_Marathon",
			},
			{
				Text: "In Mali, the Azawad Liberation Front and Jama'at " +
					"Nusrat al-Islam wal-Muslimin launch a joint offensive " +
					"against the government.",
				ArticleSlug: "2026_Mali_offensives",
			},
			{
				Text: "The Progressive Bulgaria coalition, led by former " +
					"president Rumen Radev, wins a majority of the National " +
					"Assembly in the parliamentary election, in a bid to end " +
					"the ongoing Bulgarian political crisis.",
				ArticleSlug: "2026_Bulgarian_parliamentary_election",
			},
		}},
		"itn_december.json": {1393386587, []wikipedia.ITNEntry{
			{
				Text: "American actor and filmmaker Clint Eastwood " +
					"(pictured) dies at the age of 96.",
				ArticleSlug: "Clint_Eastwood",
			},
			{
				Text: "Following the formation of Israel's 38th government, " +
					"far-right protests backed by Benjamin Netanyahu erupt " +
					"in opposition to newly elected prime minister Gadi " +
					"Eisenkot.",
				ArticleSlug: "Protests_against_the_Eisenkot_government",
			},
			{
				Text: "A coal mine explosion in West Bengal, India, leaves " +
					"at least 50 people dead.",
				ArticleSlug: "2026_Kulti_coal_mine_disaster",
			},
			{
				Text: "Indigenous Brazilian leader and environmentalist " +
					"Raoni Metuktire dies.",
				ArticleSlug: "Raoni_Metuktire",
			},
			{
				Text: "At least 64 people are killed in a 5.4 magnitude " +
					"earthquake in Gansu province, China.",
				ArticleSlug: "2026_Huining_earthquake",
			},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			page := readPage(t, name)
			require.Equal(t, want.revision, page.RevID)
			require.Equal(t, want.entries, wikipedia.ParseEntries(page.HTML))
		})
	}
}

func TestParser_TakesTheBoldLinkAndSkipsItemsWithoutOne(t *testing.T) {
	require.Equal(t,
		[]wikipedia.ITNEntry{
			{Text: "In Paris, an artist dies.", ArticleSlug: "Artist"},
			{Text: "In Rome, the cup ends.", ArticleSlug: "Cup"},
		},
		wikipedia.ParseEntries(`<div class="mw-parser-output"><ul>
			<li><b>In</b> <a href="/wiki/Paris">Paris</a>, it rains.</li>
			<li>In <a href="/wiki/Paris">Paris</a>, <b><a
				href="/wiki/Artist#Death">an artist</a></b> dies.</li>
			<li>In <a href="/wiki/Rome">Rome</a>, <a
				href="/wiki/Cup"><b>the cup</b></a> ends.</li>
			<li><b><a href="/w/index.php?title=New&redlink=1">New</a></b>.</li>
		</ul></div>`))
	require.Empty(t, wikipedia.ParseEntries(""))
}

func TestDecodeResponse_FailsWithoutAPage(t *testing.T) {
	for body, want := range map[string]string{
		`{"error":{"code":"missingtitle","info":"The page you specified ` +
			`doesn't exist."},"servedby":"mw-api-ext"}`: "missingtitle",
		`{"parse":{"title":"Template:In the news"}}`: "no revision",
		`<!DOCTYPE html>`: "decode",
	} {
		_, err := wikipedia.DecodeResponse([]byte(body))
		require.ErrorContains(t, err, want)
	}
}
