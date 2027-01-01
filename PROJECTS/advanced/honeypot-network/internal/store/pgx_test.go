/*
©AngelaMos | 2026
pgx_test.go

Tests for what a real PostgreSQL makes of the queries

Each test gets an empty database with all migrations. Without a server in
HIVE_TEST_DATABASE_URL, all but the test for the pool are skipped. The recipe
test-db of the Justfile starts one in Docker.

Tests:
  Closing the store waits only for a while for a connection that is in use
  Every month finds its partitions, also if several sensors create them at once
  Events and sessions come back as they were stored, in a stable order
  Names, passwords and files may hold any bytes, and a name any length
  An unknown password is not counted as a blank one
  Indicators are merged and exported in full, and writers do not deadlock
  Every copy of a file gets a row, and only the first one keeps the content
  An attacker keeps the last known tool and location

Connects to:
  pgx.go, text.go - the code under test
  database.go (testkit) - creates and removes the databases
*/

package store

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/testkit"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const (
	testSensor = "hive-test"
	attackerIP = "203.0.113.77"
)

func openStore(t *testing.T) *PgxStore {
	t.Helper()

	ctx := context.Background()
	cfg := config.Default().Database
	cfg.DSN = testkit.Database(t)
	s, err := NewPgxStore(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(s.Close)

	require.NoError(t, s.EnsurePartitions(ctx, time.Now()))
	require.NoError(t, s.UpsertSensor(ctx, &types.Sensor{
		ID:        testSensor,
		Hostname:  "test",
		Region:    "local",
		StartedAt: time.Now().UTC(),
	}))
	return s
}

func TestCloseWaitsOnlyForAWhileForAConnectionInUse(t *testing.T) {
	s := openStore(t)
	conn, err := s.pool.Acquire(context.Background())
	require.NoError(t, err)
	t.Cleanup(conn.Release)

	started := time.Now()
	s.Close()
	assert.InDelta(t,
		config.DefaultDBCloseTimeout.Seconds(),
		time.Since(started).Seconds(), 1,
	)
}

func newEvent(id string, at time.Time) *types.Event {
	return &types.Event{
		ID:            id,
		SessionID:     "session-" + id,
		SensorID:      testSensor,
		Timestamp:     at,
		ReceivedAt:    at,
		ServiceType:   types.ServiceFTP,
		EventType:     types.EventCommand,
		SourceIP:      attackerIP,
		SourcePort:    40000,
		DestPort:      2121,
		SchemaVersion: 1,
		ServiceData:   json.RawMessage(`{"command": "NOOP"}`),
	}
}

func newSession(id string) *types.Session {
	return &types.Session{
		ID:          id,
		SensorID:    testSensor,
		StartedAt:   time.Now().UTC(),
		ServiceType: types.ServiceSSH,
		SourceIP:    attackerIP,
		SourcePort:  40000,
		DestPort:    2222,
	}
}

func TestPoolFollowsTheConfiguration(t *testing.T) {
	pool, err := poolConfig(config.DatabaseConfig{
		DSN:         "postgres://hive:hive@localhost/hive",
		PoolMin:     1,
		PoolMax:     3,
		ConnTimeout: 4 * time.Second,
		IdleTimeout: 5 * time.Second,
	})
	require.NoError(t, err)

	assert.EqualValues(t, 1, pool.MinConns)
	assert.EqualValues(t, 3, pool.MaxConns)
	assert.Equal(t, 4*time.Second, pool.ConnConfig.ConnectTimeout)
	assert.Equal(t, 5*time.Second, pool.MaxConnIdleTime)
}

func TestEveryMonthFindsItsPartitionsReady(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()

	now := time.Now().UTC()
	for month := range time.Month(13) {
		first := time.Date(
			now.Year(), now.Month()+month, 1, 0, 0, 0, 0, time.UTC,
		)
		id := first.Format(time.DateOnly)

		require.NoError(t, s.InsertEvent(ctx, newEvent(id, first)))
		sess := newSession(id)
		sess.StartedAt = first
		require.NoError(t, s.SaveSession(ctx, sess))
		require.NoError(t, s.InsertCredential(ctx, &types.Credential{
			SessionID: id, Timestamp: first, SourceIP: attackerIP,
		}))

		require.NoError(t, s.EnsurePartitions(ctx, first))
	}
}

func TestSensorsCanCreateTheSamePartitionsAtOnce(t *testing.T) {
	s := openStore(t)

	for month := range 6 {
		later := time.Now().AddDate(1, month, 0)
		var sensors errgroup.Group
		for range 4 {
			sensors.Go(func() error {
				return s.EnsurePartitions(context.Background(), later)
			})
		}
		require.NoError(t, sensors.Wait())
	}
}

func TestSensorRegistrationIsRepeatable(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()

	started := time.Now().UTC().Truncate(time.Microsecond)
	require.NoError(t, s.UpsertSensor(ctx, &types.Sensor{
		ID:        testSensor,
		Hostname:  "renamed",
		Region:    "eu",
		Services:  []string{"ssh", "ftp"},
		StartedAt: started,
	}))

	var got types.Sensor
	require.NoError(t, s.pool.QueryRow(ctx, `
		SELECT hostname, region, services, started_at FROM sensors`,
	).Scan(&got.Hostname, &got.Region, &got.Services, &got.StartedAt))
	assert.Equal(t, "renamed", got.Hostname)
	assert.Equal(t, "eu", got.Region)
	assert.Equal(t, []string{"ssh", "ftp"}, got.Services)
	assert.True(t, started.Equal(got.StartedAt))
}

func TestEventsSurviveARoundTrip(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Microsecond)

	located := newEvent("located", at)
	located.Tags = []string{"T1083"}
	located.Geo = &types.GeoInfo{
		CountryCode: "SE",
		Country:     "Sweden",
		City:        "Linköping",
		Latitude:    58.4167,
		Longitude:   15.6167,
		ASN:         29518,
		Org:         "Bredband2 AB",
	}
	require.NoError(t, s.InsertEvent(ctx, located))
	unlocated := newEvent("unlocated", at.Add(-time.Second))
	require.NoError(t, s.InsertBatch(ctx, []*types.Event{unlocated}))

	events, total, err := s.ListEvents(ctx, "", 10, 0)
	require.NoError(t, err)
	assert.EqualValues(t, 2, total)
	require.Len(t, events, 2)
	for _, ev := range events {
		ev.Timestamp = ev.Timestamp.UTC()
		ev.ReceivedAt = ev.ReceivedAt.UTC()
	}
	assert.Equal(t, located, events[0])
	unlocated.Tags = []string{}
	assert.Equal(t, unlocated, events[1])
}

func TestEventDataAcceptsAnyBytes(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	at := time.Now().UTC()

	typed := newEvent("typed", at)
	typed.ServiceData = json.RawMessage(`{"raw": "a\\u0000b"}`)
	binary := newEvent("binary", at.Add(-time.Second))
	binary.ServiceData = json.RawMessage(`{"raw": "a\u0000b\\\u0000"}`)
	none := newEvent("none", at.Add(-2*time.Second))
	none.ServiceData = nil
	require.NoError(t, s.InsertEvent(ctx, typed))
	require.NoError(t, s.InsertBatch(ctx, []*types.Event{binary, none}))

	events, _, err := s.ListEvents(ctx, "", 10, 0)
	require.NoError(t, err)
	require.Len(t, events, 3)
	assert.JSONEq(t,
		`{"raw": "a\\u0000b"}`, string(events[0].ServiceData),
	)
	assert.JSONEq(t,
		`{"raw": "a\\x00b\\\\x00"}`, string(events[1].ServiceData),
	)
	assert.Nil(t, events[2].ServiceData)
}

func TestEventsArePagedInAStableOrder(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	at := time.Now().UTC()

	const stored, pageSize = 7, 3
	for i := range stored {
		require.NoError(t, s.InsertEvent(
			ctx, newEvent(fmt.Sprintf("%02d", i), at),
		))
	}
	other := newEvent("other", at)
	other.SourceIP = "198.51.100.9"
	require.NoError(t, s.InsertEvent(ctx, other))

	var ids []string
	for offset := 0; offset < stored; offset += pageSize {
		events, total, err := s.ListEvents(
			ctx, attackerIP, pageSize, offset,
		)
		require.NoError(t, err)
		require.EqualValues(t, stored, total)
		for _, ev := range events {
			ids = append(ids, ev.ID)
		}
	}
	assert.Equal(t,
		[]string{"06", "05", "04", "03", "02", "01", "00"}, ids,
	)
}

func TestSessionEventsComeOldestFirst(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	at := time.Now().UTC()

	for i := range 3 {
		ev := newEvent(
			fmt.Sprint(i), at.Add(time.Duration(i)*time.Second),
		)
		ev.SessionID = "shared"
		require.NoError(t, s.InsertEvent(ctx, ev))
	}
	require.NoError(t, s.InsertEvent(ctx, newEvent("other", at)))

	events, total, err := s.ListSessionEvents(ctx, "shared", 2, 1)
	require.NoError(t, err)
	assert.EqualValues(t, 3, total)
	require.Len(t, events, 2)
	assert.Equal(t, "1", events[0].ID)
	assert.Equal(t, "2", events[1].ID)
}

func TestEndedSessionKeepsItsSummary(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()

	sess := newSession("ended")
	require.NoError(t, s.SaveSession(ctx, sess))
	open, err := s.GetSession(ctx, sess.ID)
	require.NoError(t, err)
	assert.Nil(t, open.EndedAt)
	for _, technique := range []string{"T1105", "T1059.004", "T1105"} {
		require.NoError(t, s.InsertDetection(
			ctx, &types.MITREDetection{
				SessionID:   sess.ID,
				TechniqueID: technique,
				ServiceType: sess.ServiceType,
				DetectedAt:  sess.StartedAt,
			},
		))
	}

	ended := sess.StartedAt.Add(time.Minute)
	sess.EndedAt = &ended
	sess.LoginSuccess = true
	sess.Username = "ro\x00ot\xff"
	sess.ClientVersion = "SSH-2.0-\x00client"
	sess.CommandCount = 3
	require.NoError(t, s.SaveSession(ctx, sess))

	got, err := s.GetSession(ctx, sess.ID)
	require.NoError(t, err)
	require.NotNil(t, got.EndedAt)
	assert.WithinDuration(t, ended, *got.EndedAt, time.Millisecond)
	assert.True(t, got.LoginSuccess)
	assert.Equal(t, `ro\x00ot`+"\uFFFD", got.Username)
	assert.Equal(t, `SSH-2.0-\x00client`, got.ClientVersion)
	assert.Equal(t, 3, got.CommandCount)
	assert.Equal(t, []string{"T1059.004", "T1105"}, got.MITRETechniques)

	listed, total, err := s.ListSessions(ctx, "ssh", 10, 0)
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	assert.Equal(t, []*types.Session{got}, listed)
}

func TestSessionEndIsStoredWithoutItsStart(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()

	sess := newSession("no-start")
	ended := sess.StartedAt.Add(time.Minute)
	sess.EndedAt = &ended
	require.NoError(t, s.SaveSession(ctx, sess))

	got, err := s.GetSession(ctx, sess.ID)
	require.NoError(t, err)
	assert.NotNil(t, got.EndedAt)
	assert.Equal(t, attackerIP, got.SourceIP)
}

func TestCredentialsAcceptAnyBytes(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()

	require.NoError(t, s.InsertCredential(ctx, &types.Credential{
		SessionID:   "s",
		Timestamp:   time.Now().UTC(),
		ServiceType: types.ServiceSSH,
		SourceIP:    attackerIP,
		Username:    "ro\x00ot",
		Password:    new("\xff\xfe\x00"),
		AuthMethod:  "password",
	}))

	pairs, err := s.TopPairs(ctx, 10)
	require.NoError(t, err)
	assert.Equal(t, []CredentialPairCount{{
		Username: `ro\x00ot`, Password: "\uFFFD" + `\x00`, Count: 1,
	}}, pairs)
}

func TestCredentialsAcceptNamesOfAnyLength(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()

	incompressible := make([]byte, 6<<10)
	_, _ = rand.Read(incompressible)
	username := base64.StdEncoding.EncodeToString(incompressible)
	require.NoError(t, s.InsertCredential(ctx, &types.Credential{
		SessionID: "s", Timestamp: time.Now().UTC(),
		SourceIP: attackerIP, Username: username, Password: new("x"),
	}))

	usernames, err := s.TopUsernames(ctx, 10)
	require.NoError(t, err)
	assert.Equal(t, []CredentialCount{{
		Value: username[:config.DefaultMaxIndexedSize], Count: 1,
	}}, usernames)
}

func TestUnknownPasswordIsNotABlankOne(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()

	for _, password := range []*string{nil, nil, nil, new(""), new("")} {
		require.NoError(t, s.InsertCredential(ctx, &types.Credential{
			SessionID: "s", Timestamp: time.Now().UTC(),
			SourceIP: attackerIP, Username: "root", Password: password,
		}))
	}

	usernames, err := s.TopUsernames(ctx, 10)
	require.NoError(t, err)
	assert.Equal(t, []CredentialCount{{Value: "root", Count: 5}}, usernames)
	passwords, err := s.TopPasswords(ctx, 10)
	require.NoError(t, err)
	assert.Equal(t, []CredentialCount{{Value: "", Count: 2}}, passwords)
	pairs, err := s.TopPairs(ctx, 10)
	require.NoError(t, err)
	assert.Equal(t,
		[]CredentialPairCount{{Username: "root", Count: 2}}, pairs,
	)
}

func TestRepeatedIndicatorsAreMerged(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()

	at := time.Now().UTC()
	for _, tags := range [][]string{
		nil, {"scanner", "exploit-attempt"}, {"scanner", "service:ssh"},
	} {
		require.NoError(t, s.UpsertIOCs(ctx, []*types.IOC{{
			Type:       types.IOCIPv4,
			Value:      attackerIP,
			FirstSeen:  at,
			LastSeen:   at,
			SightCount: 1,
			Tags:       tags,
		}}))
	}

	iocs, total, err := s.ListIOCs(ctx, 10, 0)
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	require.Len(t, iocs, 1)
	assert.Equal(t, 3, iocs[0].SightCount)
	assert.Equal(t,
		[]string{"exploit-attempt", "scanner", "service:ssh"},
		iocs[0].Tags,
	)
}

func TestOverlappingIndicatorsDoNotDeadlock(t *testing.T) {
	s := openStore(t)
	at := time.Now().UTC()

	var iocs []*types.IOC
	for i := range 20 {
		iocs = append(iocs, &types.IOC{
			Type:      types.IOCURL,
			Value:     fmt.Sprintf("http://evil.example/%d", i),
			FirstSeen: at,
			LastSeen:  at,
		})
	}
	reversed := slices.Clone(iocs)
	slices.Reverse(reversed)

	var writers errgroup.Group
	for _, order := range [][]*types.IOC{iocs, reversed} {
		writers.Go(func() error {
			for range 100 {
				err := s.UpsertIOCs(context.Background(), order)
				if err != nil {
					return err
				}
			}
			return nil
		})
	}
	require.NoError(t, writers.Wait())
}

func TestExportIsCompleteAndFiltered(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()

	const addresses = 1200
	_, err := s.pool.Exec(ctx, `
		INSERT INTO iocs (type, value)
		SELECT 'ipv4', '198.51.' || i / 256 || '.' || i % 256
		FROM generate_series(1, $1::int) AS i
		UNION ALL VALUES
			('ipv6'::ioc_type, '2001:db8::1'),
			('url', 'http://evil.example/')`,
		addresses,
	)
	require.NoError(t, err)

	all, err := s.ExportIOCs(ctx)
	require.NoError(t, err)
	assert.Len(t, all, addresses+2)

	filtered, err := s.ExportIOCs(ctx, types.IOCIPv4, types.IOCIPv6)
	require.NoError(t, err)
	assert.Len(t, filtered, addresses+1)
	for _, ioc := range filtered {
		require.NotEqual(t, types.IOCURL, ioc.Type)
	}
}

func TestFileContentIsKeptOncePerHash(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()

	upload := &types.CapturedFile{
		SessionID: "first",
		Timestamp: time.Now().UTC(),
		SourceIP:  attackerIP,
		Service:   types.ServiceFTP,
		Filename:  "bot\x00.elf",
		Size:      5,
		SHA256:    "2cf24dba",
		MD5:       "5d41402a",
		MimeType:  "application/octet-stream",
		Content:   []byte("he\x00lo"),
	}
	require.NoError(t, s.InsertFile(ctx, upload))
	again := *upload
	again.SessionID = "second"
	require.NoError(t, s.InsertFile(ctx, &again))
	other := *upload
	other.SessionID, other.SHA256 = "third", "9f86d081"
	require.NoError(t, s.InsertFile(ctx, &other))

	rows, err := s.pool.Query(ctx, `
		SELECT session_id || ' ' || filename || ' ' ||
			COALESCE(encode(content, 'hex'), 'elsewhere')
		FROM captured_files ORDER BY id`)
	require.NoError(t, err)
	stored, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	assert.Equal(t, []string{
		`first bot\x00.elf 6865006c6f`,
		`second bot\x00.elf elsewhere`,
		`third bot\x00.elf 6865006c6f`,
	}, stored)
}

func TestToolFamilyOutlivesEventsWithoutOne(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()

	for _, family := range []string{"", "paramiko", "", "sqlmap", ""} {
		require.NoError(t, s.UpsertAttacker(ctx, &types.Attacker{
			IP: attackerIP, ToolFamily: family,
		}))
	}

	attacker, err := s.GetAttackerByIP(ctx, attackerIP)
	require.NoError(t, err)
	assert.Equal(t, "sqlmap", attacker.ToolFamily)
}

func TestEventsWithoutACountryAreCountedTogether(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()

	at := time.Now().UTC()
	for id, info := range map[string]*types.GeoInfo{
		"no location":        nil,
		"known network":      {ASN: 1221, Org: "Telstra Pty Ltd"},
		"known country":      {CountryCode: "SE"},
		"known country, 2nd": {CountryCode: "SE"},
	} {
		ev := newEvent(id, at)
		ev.Geo = info
		require.NoError(t, s.InsertEvent(ctx, ev))
	}

	countries, err := s.CountByCountry(ctx, at.Add(-time.Hour))
	require.NoError(t, err)
	assert.Equal(t, map[string]int64{"unknown": 2, "SE": 2}, countries)
}

func TestAttackerKeepsTheLatestKnownLocation(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()

	unknown := types.GeoInfo{}
	sweden := types.GeoInfo{
		CountryCode: "SE", Country: "Sweden", City: "Linköping",
		Latitude: 58.4167, Longitude: 15.6167,
	}
	network := types.GeoInfo{ASN: 29518, Org: "Bredband2 AB"}
	norway := types.GeoInfo{
		CountryCode: "NO", Country: "Norway",
		Latitude: 62, Longitude: 10,
	}
	swedenAndNetwork, norwayAndNetwork := sweden, norway
	swedenAndNetwork.ASN, swedenAndNetwork.Org = network.ASN, network.Org
	norwayAndNetwork.ASN, norwayAndNetwork.Org = network.ASN, network.Org

	for i, step := range []struct{ seen, want types.GeoInfo }{
		{unknown, unknown},
		{sweden, sweden},
		{network, swedenAndNetwork},
		{unknown, swedenAndNetwork},
		{norway, norwayAndNetwork},
	} {
		require.NoError(t, s.UpsertAttacker(ctx, &types.Attacker{
			IP: attackerIP, Geo: step.seen,
		}))
		attacker, err := s.GetAttackerByIP(ctx, attackerIP)
		require.NoError(t, err)
		assert.Equal(t, step.want, attacker.Geo, "step %d", i)
	}
}

func TestSourcesOfLocationsAreNotForgotten(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()

	for _, name := range []string{
		config.MaxMind, config.DBIP, config.DBIP,
	} {
		require.NoError(t, s.AddGeoSource(ctx, name))
	}
	sources, err := s.GeoSources(ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{config.DBIP, config.MaxMind}, sources)
}

func TestAttackersAreCountedBeyondOnePage(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()

	now := time.Now().UTC()
	for i := range 6 {
		seen := now.Add(-time.Duration(i) * time.Hour)
		require.NoError(t, s.UpsertAttacker(ctx, &types.Attacker{
			IP:        fmt.Sprintf("203.0.113.%d", i),
			FirstSeen: seen,
			LastSeen:  seen,
		}))
	}

	since := now.Add(-150 * time.Minute)
	attackers, total, err := s.TopAttackers(ctx, since, 2, 0)
	require.NoError(t, err)
	assert.Len(t, attackers, 2)
	assert.EqualValues(t, 3, total)
}

func TestSessionsAndIndicatorsHaveStablePages(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	at := time.Now().UTC()
	const stored, pageSize = 30, 5
	var wantIDs, wantValues []string
	for i := range stored {
		when := at.Add(time.Duration(i%3) * time.Second)
		session := newSession(fmt.Sprintf("%02d", i))
		session.StartedAt = when
		wantIDs = append(wantIDs, session.ID)
		wantValues = append(wantValues, fmt.Sprintf("192.0.2.%d", i))
		require.NoError(t, s.SaveSession(ctx, session))
		require.NoError(t, s.UpsertIOCs(ctx, []*types.IOC{{
			Type: types.IOCIPv4, Value: wantValues[i],
			FirstSeen: when, LastSeen: when, SightCount: 1,
		}}))
	}

	_, err := s.pool.Exec(ctx, "ANALYZE sessions; ANALYZE iocs")
	require.NoError(t, err)
	for _, service := range []string{"", "ssh"} {
		var ids []string
		for offset := 0; offset < stored; offset += pageSize {
			page, total, err := s.ListSessions(ctx, service, pageSize, offset)
			require.NoError(t, err)
			require.EqualValues(t, stored, total)
			for _, session := range page {
				ids = append(ids, session.ID)
			}
		}
		assert.ElementsMatch(t, wantIDs, ids, service)
	}

	var values []string
	for offset := 0; offset < stored; offset += pageSize {
		page, total, err := s.ListIOCs(ctx, pageSize, offset)
		require.NoError(t, err)
		require.EqualValues(t, stored, total)
		for _, indicator := range page {
			values = append(values, indicator.Value)
		}
	}
	assert.ElementsMatch(t, wantValues, values)
}
