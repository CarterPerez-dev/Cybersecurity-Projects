/*
©AngelaMos | 2026
client_test.go

Tests for the GDELT client, against a local server in place of the project

serve answers with the archives that a test gives it. pack makes an honest
one, and declare makes one whose header claims another size.

Tests:
  The newest file is found in the list, and a list without one is an error
  The articles of a recorded file are counted, in all and about each theme, also
    if there is none about it
  A row with megabytes of links does not cost the articles after it
  An article of 45,000 characters counts like any other
  A file as large as the largest one that GDELT has published is counted
  A file that is missing is told apart from one that is broken
  An archive that is damaged, too large or lies about its size is refused

Connects to:
  client.go - the code under test
  baseline_test.go - has terror()
  collector_test.go - uses pack() as well
*/

package gdelt_test

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/gdelt"
)

const (
	recordedStamp = "20261226153000"
	recordedList  = `43206 58016af4bc6e3041bc8a89149136c8a1 http://data.gdeltproject.org/gdeltv2/20261226161500.export.CSV.zip
57669 c0ffd2258d66509ea0f69fddece3d5e1 http://data.gdeltproject.org/gdeltv2/20261226161500.mentions.CSV.zip
2835286 644dd37ee06f03f7e7e289a248cf7c52 http://data.gdeltproject.org/gdeltv2/20261226161500.gkg.csv.zip
`
)

var recordedFile = time.Date(2026, 12, 26, 15, 30, 0, 0, time.UTC)

func serve(t *testing.T, answers map[string][]byte) *gdelt.Client {
	t.Helper()
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			name := strings.TrimPrefix(r.URL.Path, "/gdeltv2/")
			body, ok := answers[name]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(body)
		}),
	)
	t.Cleanup(srv.Close)
	return gdelt.NewClient(gdelt.ClientConfig{BaseURL: srv.URL})
}

func pack(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var archive bytes.Buffer
	files := zip.NewWriter(&archive)
	file, err := files.Create(name)
	require.NoError(t, err)
	_, err = file.Write(content)
	require.NoError(t, err)
	require.NoError(t, files.Close())
	return archive.Bytes()
}

func declare(
	t *testing.T,
	name string,
	content []byte,
	size uint64,
) []byte {
	t.Helper()
	honest := pack(t, name, content)
	files, err := zip.NewReader(bytes.NewReader(honest), int64(len(honest)))
	require.NoError(t, err)
	header := files.File[0].FileHeader
	header.UncompressedSize64 = size
	raw, err := files.File[0].OpenRaw()
	require.NoError(t, err)

	var archive bytes.Buffer
	liar := zip.NewWriter(&archive)
	file, err := liar.CreateRaw(&header)
	require.NoError(t, err)
	_, err = io.Copy(file, raw)
	require.NoError(t, err)
	require.NoError(t, liar.Close())
	return archive.Bytes()
}

func TestClient_ReadsTheNewestFileFromTheList(t *testing.T) {
	newest, err := serve(t, map[string][]byte{
		"lastupdate.txt": []byte(recordedList),
	}).NewestFile(t.Context())
	require.NoError(t, err)
	require.Equal(t, time.Date(2026, 12, 26, 16, 15, 0, 0, time.UTC), newest)

	for name, list := range map[string]string{
		"empty":           "",
		"no article file": strings.ReplaceAll(recordedList, ".gkg.", ".ggg."),
		"no time":         strings.ReplaceAll(recordedList, "20261226161500", "x"),
		"another page":    strings.Repeat("<p>GDELT</p>", 1000) + recordedList,
	} {
		_, err := serve(t, map[string][]byte{
			"lastupdate.txt": []byte(list),
		}).NewestFile(t.Context())
		require.Error(t, err, name)
	}
}

func TestClient_CountsTheArticlesOfEveryTheme(t *testing.T) {
	const ofNoArticle, norOfThisOne = "WATER_ON_MARS", "LIFE_ON_MARS"
	rows, err := os.ReadFile("testdata/" + recordedStamp + ".gkg.csv")
	require.NoError(t, err)
	count, err := serve(t, map[string][]byte{
		recordedStamp + ".gkg.csv.zip": pack(
			t, recordedStamp+".gkg.csv", rows),
	}).CountArticles(t.Context(), recordedFile, slices.Concat(
		[]string{ofNoArticle}, gdelt.DefaultThemes, []string{norOfThisOne}))
	require.NoError(t, err)
	require.Equal(t, gdelt.Count{
		Articles: 7,
		Themes: map[string]int{
			ofNoArticle:            0,
			norOfThisOne:           0,
			"NATURAL_DISASTER":     2,
			"ARMEDCONFLICT":        3,
			"TAX_DISEASE_OUTBREAK": 1,
			"ECON_BANKRUPTCY":      1,
			"TERROR":               2,
		},
	}, count)
}

func TestClient_AnArticleWithMegabytesDoesNotCostTheFile(t *testing.T) {
	const name = recordedStamp + ".gkg.csv"
	links := strings.Repeat("<LINK>https://example.com/</LINK>", 100_000)
	themes, others := strings.Repeat("\t", 7)+"TERROR;",
		strings.Repeat("\t", 19)
	inLastColumn := themes + others + links + "\n"
	inAnotherColumn := themes + links + others + "\n"
	ordinary := themes + others + "\n"

	count, err := serve(t, map[string][]byte{
		name + ".zip": pack(t, name,
			[]byte(inLastColumn+inAnotherColumn+ordinary)),
	}).CountArticles(t.Context(), recordedFile, []string{"TERROR"})
	require.NoError(t, err)
	require.Equal(t, terror(2, 2), count)
}

func TestClient_CountsArticlesAsLongAsTheLongestOfADay(t *testing.T) {
	const (
		name        = recordedStamp + ".gkg.csv"
		longestSeen = 45_000
	)
	article := strings.Repeat("\t", 7) + "TERROR;" + strings.Repeat("\t", 10) +
		strings.Repeat("x", longestSeen) + strings.Repeat("\t", 9) + "\n"

	count, err := serve(t, map[string][]byte{
		name + ".zip": pack(t, name, []byte(strings.Repeat(article, 3))),
	}).CountArticles(t.Context(), recordedFile, []string{"TERROR"})
	require.NoError(t, err)
	require.Equal(t, terror(3, 3), count)
}

func TestClient_CountsAFileAsLargeAsTheLargestThatWasPublished(t *testing.T) {
	const (
		name           = recordedStamp + ".gkg.csv"
		largestArchive = 51_090_571
		largestContent = 155_475_115
	)
	article := []byte(strings.Repeat("\t", 7) + "TERROR;" +
		strings.Repeat("\t", 19) + strings.Repeat("x", 1<<20) + "\n")

	for method, size := range map[uint16]int{
		zip.Store: largestArchive, zip.Deflate: largestContent,
	} {
		var archive bytes.Buffer
		files := zip.NewWriter(&archive)
		files.RegisterCompressor(zip.Deflate,
			func(w io.Writer) (io.WriteCloser, error) {
				return flate.NewWriter(w, flate.BestSpeed)
			})
		file, err := files.CreateHeader(
			&zip.FileHeader{Name: name, Method: method})
		require.NoError(t, err)
		articles := size/len(article) + 1
		for range articles {
			_, err = file.Write(article)
			require.NoError(t, err)
		}
		require.NoError(t, files.Close())

		count, err := serve(t, map[string][]byte{
			name + ".zip": archive.Bytes(),
		}).CountArticles(t.Context(), recordedFile, []string{"TERROR"})
		require.NoError(t, err)
		require.Equal(t, terror(articles, articles), count)
	}
}

func TestClient_AFileCanBeMissing(t *testing.T) {
	_, err := serve(t, nil).
		CountArticles(t.Context(), recordedFile, gdelt.DefaultThemes)
	require.ErrorIs(t, err, gdelt.ErrMissing)
}

func TestClient_RefusesABrokenFile(t *testing.T) {
	const name = recordedStamp + ".gkg.csv"
	rows, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	intact := pack(t, name, rows)
	damaged := bytes.Clone(intact)
	damaged[len(damaged)/2] ^= 0xff
	articleWithoutThemes := strings.Repeat("\t", 26) + "\n"

	for problem, tc := range map[string]struct {
		archive []byte
		reason  string
	}{
		"no archive":       {[]byte("<!DOCTYPE html>"), "not a valid zip"},
		"another file":     {pack(t, "x.csv", rows), "not in its archive"},
		"damaged":          {damaged, recordedStamp},
		"too large":        {make([]byte, 96<<20+1), "more than 100663296"},
		"too large inside": {declare(t, name, rows, 320<<20+1), "unpacks to"},
		"larger than it says": {
			declare(t, name, rows, uint64(len(rows)-1)), "zip",
		},
		"one endless row": {
			pack(t, name, bytes.Repeat([]byte("TERROR;"), 1<<20)),
			"no article with a theme",
		},
		"other columns": {
			pack(t, name, []byte("TERROR\n"+articleWithoutThemes)),
			"no article with a theme",
		},
	} {
		_, err := serve(t, map[string][]byte{name + ".zip": tc.archive}).
			CountArticles(t.Context(), recordedFile, gdelt.DefaultThemes)
		require.ErrorIs(t, err, gdelt.ErrBroken, problem)
		require.ErrorContains(t, err, tc.reason, problem)
	}
}
