/*
©AngelaMos | 2026
download_test.go

Downloads from a website that exists only in the memory of the test

What arrives is unpacked and written in blocks of 32 KB. The databases
of testkit are smaller than that and would be written all at once, so a
test that wants to see a file half written has to enlarge them.

Tests:
  Missing, old and unreadable files of DB-IP are downloaded, but none of MaxMind
  The file of the month before will do while the new one is missing
  A download that fails or hangs changes nothing, and is repeated after an hour
  Two processes do not damage each other's files, and leftovers are removed
  Lookups go on while a file is replaced

Connects to:
  download.go, database.go - the code under test
  lookup_test.go - has openLookup(), assertLocated() and the files of MaxMind
  geoip.go (testkit) - has the databases that the website offers
*/

package geo

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/testkit"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const (
	cityURL  = "https://download.db-ip.com/free/dbip-city-lite-"
	asnURL   = "https://download.db-ip.com/free/dbip-asn-lite-"
	urlEnd   = ".mmdb.gz"
	cityFile = "dbip-city-lite.mmdb"
	asnFile  = "dbip-asn-lite.mmdb"

	day      = 24 * time.Hour
	outdated = 31 * day
)

type answer func(*http.Request) (*http.Response, error)

type website struct {
	answer answer

	mu       sync.Mutex
	requests []string
}

func (w *website) RoundTrip(req *http.Request) (*http.Response, error) {
	w.mu.Lock()
	w.requests = append(w.requests, req.URL.String())
	w.mu.Unlock()
	return w.answer(req)
}

func answerWith(status int, content []byte) answer {
	return func(*http.Request) (*http.Response, error) {
		reply := httptest.NewRecorder()
		reply.WriteHeader(status)
		_, _ = reply.Write(content)
		return reply.Result(), nil
	}
}

type pause struct {
	over <-chan struct{}
	req  *http.Request
}

func (p pause) Read([]byte) (int, error) {
	select {
	case <-p.over:
		return 0, io.EOF
	case <-p.req.Context().Done():
		return 0, p.req.Context().Err()
	}
}

func answerInTwoParts(
	begin []byte, goOn <-chan struct{}, end []byte,
) answer {
	return func(req *http.Request) (*http.Response, error) {
		reply, err := answerWith(http.StatusOK, nil)(req)
		reply.Body = io.NopCloser(io.MultiReader(
			bytes.NewReader(begin), pause{goOn, req},
			bytes.NewReader(end),
		))
		return reply, err
	}
}

func refuse(*http.Request) (*http.Response, error) {
	return nil, errors.New("connection refused")
}

func hang(req *http.Request) (*http.Response, error) {
	<-req.Context().Done()
	return nil, req.Context().Err()
}

func filesOf(t *testing.T, month string) answer {
	t.Helper()

	dir := testkit.GeoIPDir(t)
	files := map[string][]byte{
		cityURL + month + urlEnd: pack(
			t, read(t, filepath.Join(dir, cityFile)),
		),
		asnURL + month + urlEnd: pack(
			t, read(t, filepath.Join(dir, asnFile)),
		),
	}
	return func(req *http.Request) (*http.Response, error) {
		content, published := files[req.URL.String()]
		if !published {
			return answerWith(http.StatusNotFound, nil)(req)
		}
		return answerWith(http.StatusOK, content)(req)
	}
}

func pack(t *testing.T, content []byte) []byte {
	t.Helper()

	var packed bytes.Buffer
	writer := gzip.NewWriter(&packed)
	_, err := writer.Write(content)
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	return packed.Bytes()
}

func enlarge(database []byte) []byte {
	unused := make([]byte, 1<<20)
	_, _ = rand.Read(unused)
	metadata := bytes.LastIndex(database, []byte("\xab\xcd\xefMaxMind.com"))
	return slices.Concat(
		database[:metadata], unused, database[metadata:],
	)
}

func waitUntil(t *testing.T, date string) {
	t.Helper()

	until, err := time.Parse(time.DateOnly, date)
	require.NoError(t, err)
	time.Sleep(time.Until(until))
}

func setAge(t *testing.T, dir string, age time.Duration) {
	t.Helper()

	written := time.Now().Add(-age)
	for _, name := range fileNames(t, dir) {
		require.NoError(t, os.Chtimes(
			filepath.Join(dir, name), written, written,
		))
	}
}

func fileNames(t *testing.T, dir string) []string {
	t.Helper()

	names := []string{}
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func keepCurrent(t *testing.T, lookup *Lookup, site *website) {
	t.Helper()

	lookup.client.Transport = site
	ready := make(chan struct{})
	go lookup.KeepCurrent(t.Context(), ready)
	<-ready
	synctest.Wait()
}

func TestMissingDatabasesAreDownloaded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		waitUntil(t, "2026-12-26")
		dir := filepath.Join(t.TempDir(), "data", "geoip")
		lookup, log := openLookup(t, dir)
		assertLocated(t, lookup, "127.0.0.1", nil)

		site := &website{answer: filesOf(t, "2026-12")}
		keepCurrent(t, lookup, site)
		assertLocated(t, lookup, "127.0.0.1", &testkit.Loopback)
		assert.ElementsMatch(t, []string{
			cityURL + "2026-12" + urlEnd, asnURL + "2026-12" + urlEnd,
		}, site.requests)
		assert.Equal(t, []string{asnFile, cityFile}, fileNames(t, dir))
		assert.Contains(t, log.String(), "geoip database downloaded")

		restarted, _ := openLookup(t, dir)
		assertLocated(t, restarted, "127.0.0.1", &testkit.Loopback)
	})
}

func TestFileOfTheMonthBeforeDoesWhileTheNewOneIsMissing(t *testing.T) {
	for today, months := range map[string][2]string{
		"2026-12-01": {"2026-12", "2026-11"},
		"2027-01-01": {"2027-01", "2026-12"},
		"2027-03-31": {"2027-03", "2027-02"},
	} {
		synctest.Test(t, func(t *testing.T) {
			waitUntil(t, today)
			lookup, _ := openLookup(t, t.TempDir())
			site := &website{answer: filesOf(t, months[1])}
			keepCurrent(t, lookup, site)
			assertLocated(t, lookup, "127.0.0.1", &testkit.Loopback)
			assert.ElementsMatch(t, []string{
				cityURL + months[0] + urlEnd, cityURL + months[1] + urlEnd,
				asnURL + months[0] + urlEnd, asnURL + months[1] + urlEnd,
			}, site.requests)
		})
	}
}

func TestFailedDownloadChangesNothing(t *testing.T) {
	good := pack(t, read(t, maxMindCity))
	damaged := slices.Clone(good)
	damaged[len(damaged)-8]++
	page := []byte("<html>Try again later</html>")

	for name, failure := range map[string]answer{
		"no connection": refuse,
		"an error":      answerWith(http.StatusBadGateway, good),
		"not there":     answerWith(http.StatusNotFound, page),
		"nothing":       answerWith(http.StatusOK, nil),
		"a page":        answerWith(http.StatusOK, page),
		"a packed page": answerWith(http.StatusOK, pack(t, page)),
		"cut short":     answerWith(http.StatusOK, good[:len(good)/2]),
		"damaged":       answerWith(http.StatusOK, damaged),
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dir := testkit.GeoIPDir(t)
				setAge(t, dir, outdated)
				before := read(t, filepath.Join(dir, cityFile))
				lookup, log := openLookup(t, dir)
				keepCurrent(t, lookup, &website{answer: failure})

				assertLocated(t, lookup, "127.0.0.1", &testkit.Loopback)
				after := read(t, filepath.Join(dir, cityFile))
				assert.Equal(t, before, after)
				assert.Equal(t,
					[]string{asnFile, cityFile}, fileNames(t, dir),
				)
				assert.Contains(t, log.String(), `"level":"warn"`)
				assert.Contains(t, log.String(), "old file stays in use")
			})

			synctest.Test(t, func(t *testing.T) {
				dir := t.TempDir()
				lookup, log := openLookup(t, dir)
				keepCurrent(t, lookup, &website{answer: failure})

				assertLocated(t, lookup, "127.0.0.1", nil)
				assert.Empty(t, fileNames(t, dir))
				assert.Contains(t, log.String(), `"level":"warn"`)
				assert.Contains(t, log.String(), "without this database")
			})
		})
	}
}

func TestOnlyOutdatedFilesOfDBIPAreRenewed(t *testing.T) {
	for _, tt := range []struct {
		name     string
		age      time.Duration
		maxMind  bool
		requests int
	}{
		{"new", 0, false, 0},
		{"four weeks old", 28 * day, false, 0},
		{"more than a month old", outdated, false, 2},
		{"more than a month old, but of MaxMind", outdated, true, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dir := testkit.GeoIPDir(t)
				if tt.maxMind {
					addFile(
						t, dir, config.MaxMindCity, read(t, maxMindCity),
					)
					addFile(
						t, dir, config.MaxMindASN, read(t, maxMindASN),
					)
				}
				setAge(t, dir, tt.age)

				lookup, _ := openLookup(t, dir)
				site := &website{answer: refuse}
				keepCurrent(t, lookup, site)
				assert.Len(t, site.requests, tt.requests)
			})
		})
	}
}

func TestFileOfMaxMindReplacesOnlyItsOwnDownload(t *testing.T) {
	for _, tt := range []struct {
		name    string
		file    string
		request string
		want    *types.GeoInfo
	}{
		{
			config.MaxMindCity, maxMindCity, asnURL,
			together(types.GeoInfo{}, testkit.Loopback),
		},
		{
			config.MaxMindASN, maxMindASN, cityURL,
			together(testkit.Loopback, types.GeoInfo{}),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				waitUntil(t, "2026-12-26")
				dir := t.TempDir()
				addFile(t, dir, tt.name, read(t, tt.file))
				lookup, _ := openLookup(t, dir)

				site := &website{answer: filesOf(t, "2026-12")}
				keepCurrent(t, lookup, site)
				assert.Equal(t,
					[]string{tt.request + "2026-12" + urlEnd}, site.requests,
				)
				assertLocated(t, lookup, "127.0.0.1", tt.want)
			})
		})
	}
}

func TestUnreadableFileOfDBIPIsDownloadedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		waitUntil(t, "2026-12-26")
		dir := testkit.GeoIPDir(t)
		broken := addFile(t, dir, config.DBIPCity, []byte("<html>"))
		lookup, log := openLookup(t, dir)
		assert.Contains(t, log.String(), broken)

		keepCurrent(t, lookup, &website{answer: filesOf(t, "2026-12")})
		assertLocated(t, lookup, "127.0.0.1", &testkit.Loopback)
	})
}

func TestFilesAreRenewedWhileHiveRuns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		waitUntil(t, "2026-12-26")
		dir := t.TempDir()
		addFile(t, dir, config.DBIPCity, read(t, maxMindCity))
		addFile(t, dir, config.DBIPASN, read(t, maxMindASN))
		setAge(t, dir, 0)
		lookup, _ := openLookup(t, dir)

		keepCurrent(t, lookup, &website{answer: filesOf(t, "2027-01")})
		time.Sleep(29 * day)
		synctest.Wait()
		assertLocated(t, lookup, maxMindIP,
			together(maxMindPlace, maxMindNetwork),
		)
		assertLocated(t, lookup, "127.0.0.1", nil)

		time.Sleep(2 * day)
		synctest.Wait()
		assertLocated(t, lookup, maxMindIP, nil)
		assertLocated(t, lookup, "127.0.0.1", &testkit.Loopback)
	})
}

func TestDownloadIsRepeatedAnHourAfterItsStart(t *testing.T) {
	for name, failure := range map[string]answer{
		"refused": refuse, "silent": hang,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				waitUntil(t, "2026-12-26")
				online := time.Now().Add(config.DefaultGeoIPCheckInterval)
				files := filesOf(t, "2026-12")
				site := &website{
					answer: func(req *http.Request) (*http.Response, error) {
						if time.Now().Before(online) {
							return failure(req)
						}
						return files(req)
					},
				}

				lookup, _ := openLookup(t, t.TempDir())
				keepCurrent(t, lookup, site)
				assertLocated(t, lookup, "127.0.0.1", nil)

				time.Sleep(time.Until(online))
				synctest.Wait()
				assertLocated(t, lookup, "127.0.0.1", &testkit.Loopback)
			})
		})
	}
}

func TestHangingDownloadIsGivenUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lookup, log := openLookup(t, t.TempDir())
		started := time.Now()
		keepCurrent(t, lookup, &website{answer: hang})
		assert.Equal(t,
			config.DefaultGeoIPDownloadTimeout, time.Since(started),
		)
		assert.Equal(t,
			2, strings.Count(log.String(), "deadline exceeded"),
		)
	})
}

func TestHangingDownloadDoesNotHoldUpTheOther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		waitUntil(t, "2026-12-26")
		files := filesOf(t, "2026-12")
		lookup, _ := openLookup(t, t.TempDir())
		lookup.client.Transport = &website{
			answer: func(req *http.Request) (*http.Response, error) {
				if strings.HasPrefix(req.URL.String(), cityURL) {
					return hang(req)
				}
				return files(req)
			},
		}

		go lookup.KeepCurrent(t.Context(), make(chan struct{}))
		synctest.Wait()
		assertLocated(t, lookup, "127.0.0.1",
			together(types.GeoInfo{}, testkit.Loopback),
		)
	})
}

func TestOnlyAMissingFileIsWorthWaitingFor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := testkit.GeoIPDir(t)
		readyAfter := func() time.Duration {
			lookup, _ := openLookup(t, dir)
			started := time.Now()
			keepCurrent(t, lookup, &website{answer: hang})
			return time.Since(started)
		}

		setAge(t, dir, outdated)
		assert.Zero(t, readyAfter())

		setAge(t, dir, 0)
		require.NoError(t, os.Remove(filepath.Join(dir, cityFile)))
		assert.Equal(t, config.DefaultGeoIPDownloadTimeout, readyAfter())
	})
}

func TestDownloadEndsWithHive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lookup, log := openLookup(t, t.TempDir())
		lookup.client.Transport = &website{answer: hang}
		ctx, cancel := context.WithCancel(t.Context())
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			lookup.KeepCurrent(ctx, make(chan struct{}))
		}()
		synctest.Wait()

		stopping := time.Now()
		cancel()
		<-stopped
		assert.Zero(t, time.Since(stopping))
		assert.NotContains(t,
			log.String(), "failed", "stopping hive is no failure",
		)
	})
}

func TestLogTellsWhatHiveIsWaitingFor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lookup, log := openLookup(t, t.TempDir())
		lookup.client.Transport = &website{answer: hang}

		go lookup.KeepCurrent(t.Context(), make(chan struct{}))
		synctest.Wait()
		for _, file := range []string{cityFile, asnFile} {
			assert.Regexp(t,
				file+`".*"downloading geoip database"`, log.String(),
			)
		}
	})
}

func TestSecondHiveDoesNotDamageTheDownloadOfTheFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		waitUntil(t, "2026-12-26")
		dir := t.TempDir()
		addFile(t, dir, config.MaxMindASN, read(t, maxMindASN))
		packed := pack(t, enlarge(
			read(t, filepath.Join(testkit.GeoIPDir(t), cityFile)),
		))
		start := func(received int) (*Lookup, chan<- struct{}) {
			lookup, _ := openLookup(t, dir)
			goOn := make(chan struct{})
			lookup.client.Transport = &website{
				answer: answerInTwoParts(
					packed[:received], goOn, packed[received:],
				),
			}
			go lookup.KeepCurrent(t.Context(), make(chan struct{}))
			synctest.Wait()
			return lookup, goOn
		}

		first, finishFirst := start(len(packed) - 1)
		second, finishSecond := start(len(packed) / 100)
		want := together(testkit.Loopback, types.GeoInfo{})
		close(finishFirst)
		synctest.Wait()
		assertLocated(t, first, "127.0.0.1", want)
		restarted, _ := openLookup(t, dir)
		assertLocated(t, restarted, "127.0.0.1", want)

		close(finishSecond)
		synctest.Wait()
		assertLocated(t, second, "127.0.0.1", want)
		assert.Equal(t,
			[]string{config.MaxMindASN + extension, cityFile},
			fileNames(t, dir),
		)
	})
}

func TestLeftoversOfKilledDownloadsAreRemoved(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "sensor [1]")
		require.NoError(t, os.CopyFS(
			dir, os.DirFS(testkit.GeoIPDir(t)),
		))
		add := func(name string, age time.Duration) {
			path := filepath.Join(dir, name)
			require.NoError(t, os.WriteFile(path, []byte("half"), 0o600))
			written := time.Now().Add(-age)
			require.NoError(t, os.Chtimes(path, written, written))
		}
		const (
			abandoned  = cityFile + ".A" + partialSuffix
			inProgress = cityFile + ".B" + partialSuffix
			foreign    = "GeoLite2-City.mmdb" + partialSuffix
		)
		add(abandoned, config.DefaultGeoIPDownloadTimeout+time.Second)
		add(inProgress, config.DefaultGeoIPDownloadTimeout-time.Second)
		add(foreign, outdated)

		lookup, _ := openLookup(t, dir)
		keepCurrent(t, lookup, &website{answer: refuse})
		assert.ElementsMatch(t,
			[]string{asnFile, cityFile, inProgress, foreign},
			fileNames(t, dir),
		)

		time.Sleep(config.DefaultGeoIPCheckInterval)
		synctest.Wait()
		assert.ElementsMatch(t,
			[]string{asnFile, cityFile, foreign}, fileNames(t, dir),
		)
	})
}

func TestFileThatIsTooLargeIsRefused(t *testing.T) {
	content := read(t, maxMindCity)
	size := int64(len(content))
	path := filepath.Join(t.TempDir(), cityFile)

	require.NoError(t, unpack(
		bytes.NewReader(pack(t, content)), path, size+1,
	))
	assert.Equal(t, content, read(t, path))
	assert.ErrorContains(t, unpack(
		bytes.NewReader(pack(t, content)), path, size-1,
	), "larger than")
}

func TestLookupsGoOnWhileAFileIsReplaced(t *testing.T) {
	dir := testkit.GeoIPDir(t)
	lookup, _ := openLookup(t, dir)
	lookup.client.Transport = &website{
		answer: filesOf(t, time.Now().UTC().Format("2006-01")),
	}

	done := make(chan struct{})
	var workers sync.WaitGroup
	for range config.DefaultProcessorWorkers {
		workers.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
					assertLocated(
						t, lookup, "127.0.0.1", &testkit.Loopback,
					)
				}
			}
		})
	}
	for range 20 {
		setAge(t, dir, outdated)
		lookup.update(t.Context())
	}
	close(done)
	workers.Wait()
}
