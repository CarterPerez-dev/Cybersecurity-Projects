/*
©AngelaMos | 2026
update_test.go

Tests for the downloads, with a fake website and a fake clock

In a synctest bubble the clock starts at midnight on January 1, 2000. The files
of January are not online yet at that moment, so thisMonth is December 1999.

Tests:
  The files come without an account, and new ones once their month is over
  A broken file never replaces the old one, and is asked for again after a day
  A download counts as one that worked even if an older file has to stay
  With an account MaxMind comes first, unless DB-IP has more databases
  A slow line gets its time, and a download that hangs is given up
  The log has neither the license key nor an address that MaxMind has signed
  Lookups go on while a database is replaced

Connects to:
  update.go, source.go, service.go - the code under test
  mmdb_test.go - makes the databases
  service_test.go - uses store() and openWith() as well
*/

package geoip

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	visitor = "203.0.113.9"

	monthBefore = "1999-11"
	thisMonth   = "1999-12"
	nextMonth   = "2000-01"

	day = 24 * time.Hour
)

var errUnreachable = errors.New("network is unreachable")

type website struct {
	mu           sync.Mutex
	pages        map[string]http.HandlerFunc
	outage       bool
	halfwayPause time.Duration
	requests     map[string]int
}

func (w *website) RoundTrip(req *http.Request) (*http.Response, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.requests == nil {
		w.requests = map[string]int{}
	}
	w.requests[req.URL.String()]++
	answer, ok := w.pages[req.URL.String()]
	if !ok {
		answer = http.NotFound
	}
	if w.outage || answer == nil {
		return nil, errUnreachable
	}
	recorder := httptest.NewRecorder()
	answer(recorder, req)
	resp, body := recorder.Result(), recorder.Body.Bytes()
	half := len(body) / 2
	resp.Body = io.NopCloser(io.MultiReader(
		bytes.NewReader(body[:half]),
		pause{req.Context(), w.halfwayPause},
		bytes.NewReader(body[half:]),
	))
	return resp, nil
}

type pause struct {
	ctx    context.Context
	length time.Duration
}

func (p pause) Read([]byte) (int, error) {
	select {
	case <-p.ctx.Done():
		return 0, p.ctx.Err()
	case <-time.After(p.length):
		return 0, io.EOF
	}
}

func (w *website) setOutage(outage bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.outage = outage
}

func (w *website) requestsPerURL() map[string]int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return maps.Clone(w.requests)
}

func (w *website) serve(url string, answer http.HandlerFunc) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.pages == nil {
		w.pages = map[string]http.HandlerFunc{}
	}
	w.pages[url] = answer
}

func (w *website) publish(t *testing.T, month, city, owner string) {
	t.Helper()
	w.serve(dbipCityURL(month), send(gzipped(t, dbipCity(city))))
	w.serve(dbipASNURL(month), send(gzipped(t, dbipASN(owner))))
}

type logBuffer struct {
	mu   sync.Mutex
	text strings.Builder
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.String()
}

func send(body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write(body); err != nil {
			panic(err)
		}
	}
}

func gzipped(t *testing.T, content []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	_, err := w.Write(content)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return out.Bytes()
}

func dbipCityURL(month string) string {
	return "https://download.db-ip.com/free/dbip-city-lite-" +
		month + ".mmdb.gz"
}

func dbipASNURL(month string) string {
	return "https://download.db-ip.com/free/dbip-asn-lite-" +
		month + ".mmdb.gz"
}

func maxMindURL(edition string) string {
	return "https://download.maxmind.com/geoip/databases/" +
		edition + "/download?suffix=tar.gz"
}

func cityFile(databaseType, city string) []byte {
	return mmdb(databaseType, map[string]any{
		"country": map[string]any{
			"iso_code": "PT",
			"names":    map[string]any{"en": "Portugal"},
		},
		"subdivisions": []any{
			map[string]any{"names": map[string]any{"en": "Norte"}},
		},
		"city": map[string]any{"names": map[string]any{"en": city}},
	})
}

func asnFile(databaseType, owner string) []byte {
	return mmdb(databaseType, map[string]any{
		"autonomous_system_number":       uint32(64500),
		"autonomous_system_organization": owner,
	})
}

func dbipCity(city string) []byte {
	return cityFile("DBIP-City-Lite", city)
}

func dbipASN(owner string) []byte {
	return asnFile("DBIP-ASN-Lite (compat=GeoLite2-ASN)", owner)
}

func located(city, owner string) Lookup {
	return Lookup{
		Country: "PT",
		Region:  "Norte",
		City:    city,
		ASN:     64500,
		ASNOrg:  owner,
		Source:  SourceDBIP,
	}
}

func filesIn(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func asnName(month string) string {
	return "dbip-asn-lite-" + month + ".mmdb"
}

func cityName(month string) string {
	return "dbip-city-lite-" + month + ".mmdb"
}

func bothOf(month string) []string {
	return []string{asnName(month), cityName(month)}
}

func store(t *testing.T, dir, name string, content []byte) {
	t.Helper()
	require.NoError(t, os.CopyFS(dir, fstest.MapFS{name: {Data: content}}))
}

func openWith(t *testing.T, cfg Config) (*Service, *logBuffer) {
	t.Helper()
	logs := &logBuffer{}
	cfg.Logger = slog.New(slog.NewJSONHandler(logs, nil))
	s := Open(cfg)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s, logs
}

func keepUpdated(t *testing.T, cfg Config) (*Service, *logBuffer) {
	t.Helper()
	s, logs := openWith(t, cfg)
	go s.RunUpdateLoop(t.Context())
	synctest.Wait()
	return s, logs
}

func wait(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func TestRunUpdateLoop_LocatesVisitorsWithoutAnAccount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir, web := t.TempDir(), &website{}
		web.publish(t, thisMonth, "Porto", "Example Net")

		s, _ := keepUpdated(t, Config{Dir: dir, Transport: web})

		require.Equal(t, located("Porto", "Example Net"), s.Lookup(visitor))
		require.Equal(t, bothOf(thisMonth), filesIn(t, dir))
	})
}

func TestRunUpdateLoop_TakesTheMonthBeforeWhileAFileIsMissing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir, web := t.TempDir(), &website{}
		web.publish(t, monthBefore, "Braga", "Example Net")

		s, logs := keepUpdated(t, Config{Dir: dir, Transport: web})

		require.Equal(t, located("Braga", "Example Net"), s.Lookup(visitor))
		require.Contains(t, logs.String(), cityName(thisMonth))

		web.publish(t, thisMonth, "Porto", "Example Net")
		wait(updateInterval)
		require.Equal(t, located("Porto", "Example Net"), s.Lookup(visitor))
		require.Equal(t, bothOf(thisMonth), filesIn(t, dir))
	})
}

func TestRunUpdateLoop_RenewsTheFilesOnceTheirMonthIsOver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir, web := t.TempDir(), &website{}
		web.publish(t, thisMonth, "Porto", "Example Net")
		s, logs := keepUpdated(t, Config{Dir: dir, Transport: web})
		web.publish(t, nextMonth, "Faro", "Other Net")

		wait(publishingTime - time.Second)
		require.Equal(t, located("Porto", "Example Net"), s.Lookup(visitor))
		wait(updateInterval)
		require.Equal(t, located("Faro", "Other Net"), s.Lookup(visitor))
		require.Equal(t, bothOf(nextMonth), filesIn(t, dir))

		wait(28 * day)
		require.Equal(t, map[string]int{
			dbipCityURL(thisMonth): 1,
			dbipASNURL(thisMonth):  1,
			dbipCityURL(nextMonth): 1,
			dbipASNURL(nextMonth):  1,
		}, web.requestsPerURL())
		require.NotContains(t, logs.String(), `"level":"WARN"`)
	})
}

func brokenAnswers(t *testing.T) map[string]http.HandlerFunc {
	t.Helper()
	const page = "<html><body>502 Bad Gateway</body></html>"
	complete := gzipped(t, dbipCity("Faro"))
	return map[string]http.HandlerFunc{
		"cut off":              send(complete[:len(complete)/2]),
		"empty":                send(nil),
		"web page":             send([]byte(page)),
		"compressed web page":  send(gzipped(t, []byte(page))),
		"unknown kind of data": send(gzipped(t, cityFile("Recipes", "Faro"))),
	}
}

func refuse(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusServiceUnavailable)
}

func TestRunUpdateLoop_BrokenDownloadLeavesTheOldFileInUse(t *testing.T) {
	answers := brokenAnswers(t)
	answers["refused"] = refuse
	for name, answer := range answers {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dir, web := t.TempDir(), &website{}
				store(t, dir, asnName(thisMonth), dbipASN("Example Net"))
				store(t, dir, cityName(thisMonth), dbipCity("Porto"))
				web.serve(dbipCityURL(nextMonth), answer)
				web.serve(dbipASNURL(nextMonth), answer)
				s, logs := keepUpdated(t, Config{Dir: dir, Transport: web})

				wait(2 * publishingTime)

				require.Equal(
					t, located("Porto", "Example Net"), s.Lookup(visitor),
				)
				require.Equal(t, bothOf(thisMonth), filesIn(t, dir))
				require.Contains(t, logs.String(), "geoip download failed")
				require.Contains(t, logs.String(), cityName(nextMonth))
			})
		})
	}
}

func TestRunUpdateLoop_GetsAFileInVainOnlyOnceADay(t *testing.T) {
	for name, answer := range brokenAnswers(t) {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				web := &website{}
				for _, month := range []string{thisMonth, monthBefore} {
					web.serve(dbipCityURL(month), answer)
					web.serve(dbipASNURL(month), refuse)
				}
				s, logs := keepUpdated(t, Config{
					Dir: t.TempDir(), Transport: web,
				})

				wait(day - time.Second)
				require.Equal(t, map[string]int{
					dbipCityURL(thisMonth):   1,
					dbipCityURL(monthBefore): 1,
					dbipASNURL(thisMonth):    24,
					dbipASNURL(monthBefore):  24,
				}, web.requestsPerURL())
				require.Contains(t, logs.String(), `"next_try_in":"24h0m0s"`)
				require.Contains(t, logs.String(), `"next_try_in":"1h0m0s"`)

				web.publish(t, thisMonth, "Porto", "Example Net")
				wait(time.Second)
				require.Equal(
					t, located("Porto", "Example Net"), s.Lookup(visitor),
				)
			})
		})
	}
}

func TestRunUpdateLoop_FindsTheMonthBeforeWhileTheNewestFileIsBroken(
	t *testing.T,
) {
	synctest.Test(t, func(t *testing.T) {
		web := &website{}
		web.serve(dbipCityURL(thisMonth), send(gzipped(t, nil)))
		s, _ := keepUpdated(t, Config{Dir: t.TempDir(), Transport: web})
		require.Equal(t, Lookup{}, s.Lookup(visitor))

		web.serve(
			dbipCityURL(monthBefore), send(gzipped(t, dbipCity("Braga"))),
		)
		wait(updateInterval)

		require.Equal(t, "Braga", s.Lookup(visitor).City)
	})
}

func TestRunUpdateLoop_WorksWithoutLocationsUntilADownloadSucceeds(
	t *testing.T,
) {
	synctest.Test(t, func(t *testing.T) {
		dir, web := t.TempDir(), &website{}
		web.publish(t, thisMonth, "Porto", "Example Net")
		web.setOutage(true)

		s, logs := keepUpdated(t, Config{Dir: dir, Transport: web})

		require.Equal(t, Lookup{}, s.Lookup(visitor))
		require.Empty(t, filesIn(t, dir))
		require.Contains(t, logs.String(), errUnreachable.Error())
		require.Contains(t, logs.String(), `"in_use":[]`)

		web.setOutage(false)
		wait(updateInterval)
		require.Equal(t, located("Porto", "Example Net"), s.Lookup(visitor))
	})
}

func TestRunUpdateLoop_WaitsForASlowLine(t *testing.T) {
	const sixtyMegabytesAt8KBPerSecond = 2 * time.Hour
	synctest.Test(t, func(t *testing.T) {
		web := &website{halfwayPause: sixtyMegabytesAt8KBPerSecond}
		web.publish(t, thisMonth, "Porto", "Example Net")
		s, logs := keepUpdated(t, Config{Dir: t.TempDir(), Transport: web})

		wait(2 * web.halfwayPause)

		require.Equal(t, located("Porto", "Example Net"), s.Lookup(visitor))
		require.NotContains(t, logs.String(), `"level":"WARN"`)
	})
}

func TestRunUpdateLoop_GivesUpOnADownloadThatHangs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		web := &website{halfwayPause: day}
		web.publish(t, thisMonth, "Porto", "Example Net")
		_, logs := keepUpdated(t, Config{Dir: t.TempDir(), Transport: web})
		require.NotContains(t, logs.String(), "geoip download failed")

		wait(downloadTimeout)

		require.Contains(t, logs.String(), "geoip download failed")
	})
}

func TestRunUpdateLoop_StopsInTheMiddleOfADownload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir, web := t.TempDir(), &website{halfwayPause: day}
		web.publish(t, thisMonth, "Porto", "Example Net")
		s, logs := openWith(t, Config{Dir: dir, Transport: web})
		ctx, stop := context.WithCancel(t.Context())
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			s.RunUpdateLoop(ctx)
		}()
		synctest.Wait()
		require.Equal(t, []string{"dbip-city-lite.part"}, filesIn(t, dir))

		stop()
		synctest.Wait()

		select {
		case <-stopped:
		default:
			t.Fatal("the shutdown would have to wait for the download")
		}
		require.Empty(t, filesIn(t, dir))
		require.NotContains(t, logs.String(), "geoip download failed")
		require.Equal(
			t, 1, strings.Count(logs.String(), "geoip download started"),
		)
	})
}

func TestRunUpdateLoop_ReplacesWhatAnInterruptedStartLeftBehind(
	t *testing.T,
) {
	synctest.Test(t, func(t *testing.T) {
		dir, web := t.TempDir(), &website{}
		web.publish(t, thisMonth, "Porto", "Example Net")
		store(t, dir, cityName(thisMonth), []byte("half a database"))
		store(t, dir, "dbip-city-lite.part", []byte("half a download"))

		s, logs := keepUpdated(t, Config{Dir: dir, Transport: web})

		require.Equal(t, located("Porto", "Example Net"), s.Lookup(visitor))
		require.Equal(t, bothOf(thisMonth), filesIn(t, dir))
		require.Contains(t, logs.String(), "geoip database unreadable")
	})
}

func TestRunUpdateLoop_AnOldFileThatStaysIsNoFailedDownload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir, web := t.TempDir(), &website{}
		store(t, dir, cityName(monthBefore)+"/in the way", nil)
		web.publish(t, thisMonth, "Porto", "Example Net")

		s, logs := keepUpdated(t, Config{Dir: dir, Transport: web})

		require.Equal(t, located("Porto", "Example Net"), s.Lookup(visitor))
		require.NotContains(t, logs.String(), "geoip download failed")
		require.Contains(t, logs.String(), "geoip old file not deleted")
		require.Contains(t, logs.String(), cityName(monthBefore))
	})
}

func TestRunUpdateLoop_AsksForNothingItCannotStore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir, web := filepath.Join(t.TempDir(), "missing"), &website{}
		web.publish(t, thisMonth, "Porto", "Example Net")

		s, logs := keepUpdated(t, Config{Dir: dir, Transport: web})

		require.Equal(t, Lookup{}, s.Lookup(visitor))
		require.Contains(t, logs.String(), "geoip download failed")
		require.Empty(t, web.requestsPerURL())

		require.NoError(t, os.Mkdir(dir, 0o750))
		wait(updateInterval)
		require.Equal(t, located("Porto", "Example Net"), s.Lookup(visitor))
	})
}

func TestOpen_UsesTheNewestFileWithoutAskingForIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir, web := t.TempDir(), &website{}
		store(t, dir, cityName(monthBefore), dbipCity("Braga"))
		store(t, dir, cityName(thisMonth), dbipCity("Porto"))
		store(t, dir, asnName(nextMonth), dbipASN("Example Net"))

		s, _ := openWith(t, Config{Dir: dir, Transport: web})
		require.Equal(t, located("Porto", "Example Net"), s.Lookup(visitor))

		go s.RunUpdateLoop(t.Context())
		wait(updateInterval)
		require.Empty(t, web.requestsPerURL())
	})
}

func maxMindArchive(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var archive bytes.Buffer
	files := tar.NewWriter(&archive)
	add := func(name string, content []byte) {
		require.NoError(t, files.WriteHeader(&tar.Header{
			Name: "GeoLite2_19991228/" + name,
			Mode: 0o644,
			Size: int64(len(content)),
		}))
		_, err := files.Write(content)
		require.NoError(t, err)
	}
	add("LICENSE.txt", []byte("license"))
	add(name, content)
	require.NoError(t, files.Close())
	return gzipped(t, archive.Bytes())
}

func maxMindWebsite(t *testing.T, accountID, licenseKey string) *website {
	t.Helper()
	web := &website{}
	for edition, database := range map[string][]byte{
		"GeoLite2-City": cityFile("GeoLite2-City", "Porto"),
		"GeoLite2-ASN":  asnFile("GeoLite2-ASN", "Example Net"),
	} {
		archive := maxMindArchive(t, edition+".mmdb", database)
		web.serve(
			maxMindURL(edition),
			func(w http.ResponseWriter, r *http.Request) {
				user, password, _ := r.BasicAuth()
				if user != accountID || password != licenseKey {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				send(archive)(w, r)
			},
		)
	}
	return web
}

func locatedByMaxMind(city, owner string) Lookup {
	found := located(city, owner)
	found.Source = SourceMaxMind
	return found
}

func TestRunUpdateLoop_UsesMaxMindForThoseWhoHaveAnAccount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir, web := t.TempDir(), maxMindWebsite(t, "1234", "k_e=y")

		s, _ := keepUpdated(t, Config{
			Dir:               dir,
			MaxMindAccountID:  "1234",
			MaxMindLicenseKey: "k_e=y",
			Transport:         web,
		})

		require.Equal(
			t, locatedByMaxMind("Porto", "Example Net"), s.Lookup(visitor),
		)
		require.Equal(t, []string{
			"GeoLite2-ASN-" + thisMonth + ".mmdb",
			"GeoLite2-City-" + thisMonth + ".mmdb",
		}, filesIn(t, dir))
		require.Equal(t, map[string]int{
			maxMindURL("GeoLite2-City"): 1,
			maxMindURL("GeoLite2-ASN"):  1,
		}, web.requestsPerURL())
	})
}

func TestRunUpdateLoop_UsesDBIPWhileMaxMindRefusesTheKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir, web := t.TempDir(), maxMindWebsite(t, "1234", "k_e=y")
		web.publish(t, thisMonth, "Porto", "Example Net")

		s, logs := keepUpdated(t, Config{
			Dir:               dir,
			MaxMindAccountID:  "1234",
			MaxMindLicenseKey: "mistyped",
			Transport:         web,
		})

		require.Equal(t, located("Porto", "Example Net"), s.Lookup(visitor))
		require.Equal(t, bothOf(thisMonth), filesIn(t, dir))
		require.Contains(t, logs.String(), "401 Unauthorized")
		require.NotContains(t, logs.String(), "mistyped")

		wait(updateInterval)
		require.Regexp(
			t,
			`"in_use":.*`+cityName(thisMonth)+".*"+asnName(thisMonth),
			logs.String(),
		)
	})
}

func TestOpen_UsesTheFilesOfDBIPUntilMaxMindHasDelivered(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store(t, dir, asnName(thisMonth), dbipASN("Example Net"))
	store(t, dir, cityName(thisMonth), dbipCity("Porto"))

	s, _ := openWith(t, Config{
		Dir: dir, MaxMindAccountID: "1234", MaxMindLicenseKey: "k_e=y",
	})

	require.Equal(t, located("Porto", "Example Net"), s.Lookup(visitor))
}

func TestRunUpdateLoop_PrefersMaxMindUnlessDBIPKnowsMore(t *testing.T) {
	const city, asn = "GeoLite2-City", "GeoLite2-ASN"
	archives := map[string][]byte{
		city: maxMindArchive(t, city+".mmdb", cityFile(city, "Faro")),
		asn:  maxMindArchive(t, asn+".mmdb", asnFile(asn, "Other Net")),
	}
	everything := locatedByMaxMind("Faro", "Other Net")
	place, network := everything, everything
	place.ASN, place.ASNOrg = 0, ""
	network.Country, network.Region, network.City = "", "", ""

	for first, known := range map[string]Lookup{city: place, asn: network} {
		t.Run(first+" comes first", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				web := &website{}
				web.serve(maxMindURL(first), send(archives[first]))
				cfg := Config{
					Dir:               t.TempDir(),
					MaxMindAccountID:  "1234",
					MaxMindLicenseKey: "k_e=y",
					Transport:         web,
				}
				s, _ := keepUpdated(t, cfg)
				require.Equal(t, known, s.Lookup(visitor))

				web.publish(t, thisMonth, "Porto", "Example Net")
				wait(updateInterval)
				require.Equal(
					t, located("Porto", "Example Net"), s.Lookup(visitor),
				)

				for edition, archive := range archives {
					web.serve(maxMindURL(edition), send(archive))
				}
				wait(updateInterval)
				require.Equal(t, everything, s.Lookup(visitor))

				again, logs := openWith(t, cfg)
				require.Equal(t, everything, again.Lookup(visitor))
				require.NotContains(t, logs.String(), "dbip")
			})
		})
	}
}

func withWrongChecksum(download []byte) []byte {
	damaged := bytes.Clone(download)
	const checksumAndLength = 8
	damaged[len(damaged)-checksumAndLength]++
	return damaged
}

func TestRunUpdateLoop_ChecksWhatBothSuppliersSend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir, web := t.TempDir(), &website{}
		web.serve(maxMindURL("GeoLite2-City"), send(withWrongChecksum(
			maxMindArchive(t, "GeoLite2-City.mmdb",
				cityFile("GeoLite2-City", "Faro")),
		)))
		web.serve(dbipCityURL(thisMonth), send(withWrongChecksum(
			gzipped(t, dbipCity("Faro")),
		)))

		s, logs := keepUpdated(t, Config{
			Dir:               dir,
			MaxMindAccountID:  "1234",
			MaxMindLicenseKey: "k_e=y",
			Transport:         web,
		})

		require.Empty(t, s.Lookup(visitor).City)
		require.Empty(t, filesIn(t, dir))
		require.Equal(t, 2, strings.Count(
			logs.String(), gzip.ErrChecksum.Error(),
		))
	})
}

func TestRunUpdateLoop_SaysThatAnArchiveHoldsNoDatabase(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir, web := t.TempDir(), &website{}
		web.serve(maxMindURL("GeoLite2-City"), send(
			maxMindArchive(t, "README.txt", []byte("come back later")),
		))

		_, logs := keepUpdated(t, Config{
			Dir:               dir,
			MaxMindAccountID:  "1234",
			MaxMindLicenseKey: "k_e=y",
			Transport:         web,
		})

		require.Contains(t, logs.String(), errNoDatabase.Error())
		require.Empty(t, filesIn(t, dir))
	})
}

func TestRunUpdateLoop_KeepsSignedAddressesOutOfTheLog(t *testing.T) {
	const signed = "https://storage.example.com/x.tar.gz?signature=s3cret"
	synctest.Test(t, func(t *testing.T) {
		web := &website{}
		web.serve(
			maxMindURL("GeoLite2-City"),
			http.RedirectHandler(signed, http.StatusFound).ServeHTTP,
		)
		web.serve(signed, nil)

		_, logs := keepUpdated(t, Config{
			Dir:               t.TempDir(),
			MaxMindAccountID:  "1234",
			MaxMindLicenseKey: "k_e=y",
			Transport:         web,
		})

		require.Contains(t, logs.String(), errUnreachable.Error())
		require.NotContains(t, logs.String(), "s3cret")
	})
}

func TestRunUpdateLoop_NeedsBothHalvesOfAMaxMindAccount(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no license key": {MaxMindAccountID: "1234"},
		"no account ID":  {MaxMindLicenseKey: "k_e=y"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				web := &website{}
				web.publish(t, thisMonth, "Porto", "Example Net")
				cfg.Dir, cfg.Transport = t.TempDir(), web

				keepUpdated(t, cfg)

				require.Equal(t, map[string]int{
					dbipCityURL(thisMonth): 1,
					dbipASNURL(thisMonth):  1,
				}, web.requestsPerURL())
			})
		})
	}
}

func TestLookup_AnswersWhileADatabaseIsReplaced(t *testing.T) {
	const replacements = 200
	dir := t.TempDir()
	s, _ := openWith(t, Config{Dir: dir})
	replace := func() {
		store(t, dir, "new", dbipCity("Porto"))
		path := filepath.Join(dir, "new")
		opened, err := openDatabase(path)
		require.NoError(t, err)
		s.use(&s.sources[0].city, path, opened)
		require.NoError(t, os.Remove(path))
	}
	replace()

	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if city := s.Lookup(visitor).City; city != "Porto" {
				t.Errorf("a lookup found %q", city)
				return
			}
		}
	}()
	for range replacements {
		replace()
	}
	close(stop)
	<-stopped
}

type endless struct{}

func (endless) Read(p []byte) (int, error) { return len(p), nil }

func TestCopyAtMost_RefusesEndlessContent(t *testing.T) {
	t.Parallel()
	const limit = 1000
	var target bytes.Buffer
	content := strings.Repeat("x", limit-1)

	require.NoError(
		t, copyAtMost(&target, strings.NewReader(content), limit),
	)
	require.Equal(t, content, target.String())
	require.ErrorIs(
		t, copyAtMost(io.Discard, endless{}, limit), errTooLarge,
	)
}

func TestCopyAtMost_HasRoomForTheCityDatabase(t *testing.T) {
	t.Parallel()
	const bytesInDecember2026 = 125_263_009
	content := io.LimitReader(endless{}, bytesInDecember2026)

	require.NoError(t, copyAtMost(io.Discard, content, maxDatabaseBytes))
}
