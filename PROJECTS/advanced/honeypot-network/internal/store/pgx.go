/*
©AngelaMos | 2026
pgx.go

PostgreSQL implementation of all repository interfaces using pgxpool

Manages a connection pool with the size and the timeouts from the
configuration. Uses batch inserts for bulk operations and prepared
statements for frequent queries. Events are stored one by one all the
same, as nothing but the tests calls InsertBatch. Partitioned tables
only accept rows for the months that EnsurePartitions has created, which
are the current one and the two after it, so it has to run again before
those are over. Sensors that share a database may create a partition at
the same moment. IF NOT EXISTS does not prevent that, and the second one
gets an error that means the partition is there.

The server ends a session whose client is gone, also if the network cut
the connection without a word. Until then the session keeps its locks,
and whoever writes the same event again waits for them.

A batch is one transaction. The indicators of an event are written in
sorted order, so two workers that touch the same rows lock them in the
same order and cannot deadlock. The content of a captured file is kept
once per SHA-256 hash, unless two workers store the first copies at the
same moment.
*/

package store

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

var partitionedTables = []string{"events", "sessions", "credentials"}

const insertEvent = `
	INSERT INTO events (
		id, session_id, sensor_id, timestamp, received_at,
		service_type, event_type, source_ip, source_port,
		dest_port, protocol, schema_version, tags, service_data,
		country_code, country, city, latitude, longitude, asn, org
	) VALUES (
		$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
		$14, $15, $16, $17, $18, $19, $20, $21
	)
	ON CONFLICT DO NOTHING`

const eventColumns = `
	id, session_id, sensor_id, timestamp, received_at,
	service_type, event_type, source_ip, source_port,
	dest_port, schema_version, tags, service_data,
	country_code IS NOT NULL, COALESCE(country_code, ''),
	COALESCE(country, ''), COALESCE(city, ''),
	COALESCE(latitude, 0), COALESCE(longitude, 0),
	COALESCE(asn, 0), COALESCE(org, '')`

const sessionColumns = `
	id, sensor_id, started_at, ended_at, service_type,
	source_ip, source_port, dest_port, client_version,
	login_success, username, command_count,
	ARRAY(
		SELECT DISTINCT technique_id
		FROM mitre_detections
		WHERE session_id = sessions.id
		ORDER BY technique_id
	), threat_score, tags`

const iocColumns = `
	id, type, value, first_seen, last_seen,
	sight_count, confidence, source, tags`

const upsertAttacker = `
	INSERT INTO attackers (
		ip, first_seen, last_seen, total_events,
		total_sessions, country_code, country, city,
		latitude, longitude, asn, org,
		threat_score, tool_family, tags
	) VALUES (
		$1, $2, $3, $4, $5, $6, $7, $8,
		$9, $10, $11, $12, $13, $14, $15
	)
	ON CONFLICT (ip) DO UPDATE SET
		first_seen = LEAST(attackers.first_seen, EXCLUDED.first_seen),
		last_seen = GREATEST(attackers.last_seen, EXCLUDED.last_seen),
		total_events = attackers.total_events + EXCLUDED.total_events,
		total_sessions = attackers.total_sessions + EXCLUDED.total_sessions,
		country_code = CASE WHEN EXCLUDED.country_code = ''
			THEN attackers.country_code ELSE EXCLUDED.country_code END,
		country = CASE WHEN EXCLUDED.country_code = ''
			THEN attackers.country ELSE EXCLUDED.country END,
		city = CASE WHEN EXCLUDED.country_code = ''
			THEN attackers.city ELSE EXCLUDED.city END,
		latitude = CASE WHEN EXCLUDED.country_code = ''
			THEN attackers.latitude ELSE EXCLUDED.latitude END,
		longitude = CASE WHEN EXCLUDED.country_code = ''
			THEN attackers.longitude ELSE EXCLUDED.longitude END,
		asn = CASE WHEN EXCLUDED.asn = 0
			THEN attackers.asn ELSE EXCLUDED.asn END,
		org = CASE WHEN EXCLUDED.asn = 0
			THEN attackers.org ELSE EXCLUDED.org END,
		threat_score = GREATEST(attackers.threat_score, EXCLUDED.threat_score),
		tool_family = COALESCE(
			NULLIF(EXCLUDED.tool_family, ''), attackers.tool_family
		),
		tags = EXCLUDED.tags`

const upsertIOC = `
	INSERT INTO iocs (
		type, value, first_seen, last_seen,
		sight_count, confidence, source, tags
	) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	ON CONFLICT (type, value) DO UPDATE SET
		first_seen = LEAST(iocs.first_seen, EXCLUDED.first_seen),
		last_seen = GREATEST(iocs.last_seen, EXCLUDED.last_seen),
		sight_count = iocs.sight_count + 1,
		confidence = GREATEST(iocs.confidence, EXCLUDED.confidence),
		tags = ARRAY(
			SELECT DISTINCT tag
			FROM unnest(iocs.tags || EXCLUDED.tags) AS tag
			ORDER BY tag
		)`

type PgxStore struct {
	writer
	pool *pgxpool.Pool
}

func NewPgxStore(
	ctx context.Context, cfg config.DatabaseConfig,
) (*PgxStore, error) {
	poolCfg, err := poolConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("parsing dsn: %w", err)
	}

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("creating pool: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("pinging database: %w", err)
	}

	return &PgxStore{writer: writer{pool}, pool: pool}, nil
}

func poolConfig(cfg config.DatabaseConfig) (*pgxpool.Config, error) {
	pool, err := pgxpool.ParseConfig(cfg.DSN)
	if err != nil {
		return nil, err
	}

	pool.MinConns = int32(cfg.PoolMin)
	pool.MaxConns = int32(cfg.PoolMax)
	pool.MaxConnIdleTime = cfg.IdleTimeout
	pool.ConnConfig.ConnectTimeout = cfg.ConnTimeout
	maps.Copy(pool.ConnConfig.RuntimeParams, limitsForALostClient())
	return pool, nil
}

func limitsForALostClient() map[string]string {
	milliseconds := func(d time.Duration) string {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return map[string]string{
		"idle_in_transaction_session_timeout": milliseconds(
			config.DefaultDBAbandonTimeout,
		),
		"tcp_keepalives_idle":     milliseconds(config.DefaultDBProbeIdle),
		"tcp_keepalives_interval": milliseconds(config.DefaultDBProbeInterval),
		"tcp_keepalives_count":    strconv.Itoa(config.DefaultDBProbeCount),
	}
}

func (s *PgxStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

func (s *PgxStore) Close() {
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		s.pool.Close()
	}()

	select {
	case <-closed:
	case <-time.After(config.DefaultDBCloseTimeout):
	}
}

func (s *PgxStore) EnsurePartitions(
	ctx context.Context, now time.Time,
) error {
	now = now.UTC()

	for ahead := range time.Month(config.DefaultPartitionMonths) {
		start := time.Date(
			now.Year(), now.Month()+ahead, 1,
			0, 0, 0, 0, time.UTC,
		)
		end := start.AddDate(0, 1, 0)
		suffix := start.Format("y2006m01")

		for _, table := range partitionedTables {
			query := fmt.Sprintf(
				`CREATE TABLE IF NOT EXISTS %s_%s
				PARTITION OF %s
				FOR VALUES FROM ('%s') TO ('%s')`,
				table, suffix, table,
				start.Format(time.DateOnly),
				end.Format(time.DateOnly),
			)
			_, err := s.pool.Exec(ctx, query)
			if err != nil && !isDuplicateTable(err) {
				return fmt.Errorf(
					"creating partition %s_%s: %w",
					table, suffix, err,
				)
			}
		}
	}

	return nil
}

func isDuplicateTable(err error) bool {
	const duplicateTable = "42P07"

	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == duplicateTable
}

func (s *PgxStore) UpsertSensor(
	ctx context.Context, sensor *types.Sensor,
) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO sensors (
			id, hostname, region, services, started_at, status
		) VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (id) DO UPDATE SET
			hostname = EXCLUDED.hostname,
			region = EXCLUDED.region,
			services = EXCLUDED.services,
			started_at = EXCLUDED.started_at,
			status = EXCLUDED.status`,
		sensor.ID, sensor.Hostname, sensor.Region,
		orEmpty(sensor.Services), sensor.StartedAt, sensor.Status,
	)
	if err != nil {
		return fmt.Errorf("upserting sensor: %w", err)
	}
	return nil
}

func eventValues(ev *types.Event) []any {
	values := []any{
		ev.ID, ev.SessionID, ev.SensorID,
		ev.Timestamp, ev.ReceivedAt,
		ev.ServiceType.String(), ev.EventType.String(),
		ev.SourceIP, ev.SourcePort, ev.DestPort,
		ev.Protocol.String(), ev.SchemaVersion,
		orEmpty(ev.Tags), cleanJSON(ev.ServiceData),
	}
	if ev.Geo == nil {
		return append(values, nil, nil, nil, nil, nil, nil, nil)
	}
	return append(values,
		ev.Geo.CountryCode, ev.Geo.Country, ev.Geo.City,
		ev.Geo.Latitude, ev.Geo.Longitude,
		ev.Geo.ASN, ev.Geo.Org,
	)
}

func (w writer) InsertEvent(
	ctx context.Context, ev *types.Event,
) error {
	_, err := w.db.Exec(ctx, insertEvent, eventValues(ev)...)
	if err != nil {
		return fmt.Errorf("inserting event: %w", err)
	}

	return nil
}

func (s *PgxStore) InsertBatch(
	ctx context.Context, evs []*types.Event,
) error {
	batch := &pgx.Batch{}
	for _, ev := range evs {
		batch.Queue(insertEvent, eventValues(ev)...)
	}

	br := s.pool.SendBatch(ctx, batch)
	defer func() { _ = br.Close() }()

	for range evs {
		if _, err := br.Exec(); err != nil {
			return fmt.Errorf("batch insert: %w", err)
		}
	}

	return nil
}

func (s *PgxStore) ListEvents(
	ctx context.Context, ip string, limit, offset int,
) ([]*types.Event, int64, error) {
	const newestFirst = "timestamp DESC, id DESC"
	if ip == "" {
		return s.pageEvents(ctx, "TRUE", newestFirst, limit, offset)
	}
	return s.pageEvents(
		ctx, "source_ip = $1", newestFirst, limit, offset, ip,
	)
}

func (s *PgxStore) ListSessionEvents(
	ctx context.Context, sessionID string, limit, offset int,
) ([]*types.Event, int64, error) {
	return s.pageEvents(
		ctx, "session_id = $1", "timestamp, id",
		limit, offset, sessionID,
	)
}

func (s *PgxStore) pageEvents(
	ctx context.Context,
	where, order string,
	limit, offset int,
	args ...any,
) ([]*types.Event, int64, error) {
	var total int64
	if err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM events WHERE `+where, args...,
	).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("counting events: %w", err)
	}

	query := fmt.Sprintf(
		`SELECT %s FROM events WHERE %s
		ORDER BY %s LIMIT $%d OFFSET $%d`,
		eventColumns, where, order, len(args)+1, len(args)+2,
	)
	rows, err := s.pool.Query(
		ctx, query, append(args, limit, offset)...,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("listing events: %w", err)
	}
	defer rows.Close()

	events, err := scanEvents(rows)
	return events, total, err
}

func (s *PgxStore) CountByService(
	ctx context.Context, since time.Time,
) (map[types.ServiceType]int64, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT service_type, COUNT(*)
		FROM events
		WHERE timestamp >= $1
		GROUP BY service_type`,
		since,
	)
	if err != nil {
		return nil, fmt.Errorf("counting by service: %w", err)
	}
	defer rows.Close()

	result := make(map[types.ServiceType]int64)
	for rows.Next() {
		var svc string
		var count int64
		if err := rows.Scan(&svc, &count); err != nil {
			return nil, fmt.Errorf("scanning row: %w", err)
		}
		st, _ := types.ParseServiceType(svc)
		result[st] = count
	}

	return result, rows.Err()
}

func (s *PgxStore) CountByCountry(
	ctx context.Context, since time.Time,
) (map[string]int64, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT COALESCE(NULLIF(country_code, ''), 'unknown'), COUNT(*)
		FROM events
		WHERE timestamp >= $1
		GROUP BY 1`,
		since,
	)
	if err != nil {
		return nil, fmt.Errorf("counting by country: %w", err)
	}
	defer rows.Close()

	result := make(map[string]int64)
	for rows.Next() {
		var country string
		var count int64
		if err := rows.Scan(&country, &count); err != nil {
			return nil, fmt.Errorf("scanning row: %w", err)
		}
		result[country] = count
	}

	return result, rows.Err()
}

func (s *PgxStore) TotalCount(
	ctx context.Context,
) (int64, error) {
	var count int64
	err := s.pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM events`,
	).Scan(&count)
	return count, err
}

func (s *PgxStore) SaveSession(
	ctx context.Context, sess *types.Session,
) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO sessions (
			id, sensor_id, started_at, ended_at, service_type,
			source_ip, source_port, dest_port, client_version,
			login_success, username, command_count,
			threat_score, tags
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7,
			$8, $9, $10, $11, $12, $13, $14
		)
		ON CONFLICT (id, started_at) DO UPDATE SET
			ended_at = EXCLUDED.ended_at,
			client_version = EXCLUDED.client_version,
			login_success = EXCLUDED.login_success,
			username = EXCLUDED.username,
			command_count = EXCLUDED.command_count,
			threat_score = EXCLUDED.threat_score,
			tags = EXCLUDED.tags
		WHERE sessions.ended_at IS NULL`,
		sess.ID, sess.SensorID, sess.StartedAt, sess.EndedAt,
		sess.ServiceType.String(),
		sess.SourceIP, sess.SourcePort, sess.DestPort,
		cleanText(sess.ClientVersion), sess.LoginSuccess,
		cleanText(sess.Username), sess.CommandCount,
		sess.ThreatScore, orEmpty(sess.Tags),
	)
	if err != nil {
		return fmt.Errorf("saving session: %w", err)
	}
	return nil
}

func (s *PgxStore) GetSession(
	ctx context.Context, id string,
) (*types.Session, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT `+sessionColumns+`
		FROM sessions
		WHERE id = $1`,
		id,
	)

	return scanSession(row)
}

func (s *PgxStore) ListSessions(
	ctx context.Context,
	service string,
	limit, offset int,
) ([]*types.Session, int64, error) {
	var total int64
	countQuery := `SELECT COUNT(*) FROM sessions`
	listQuery := `SELECT ` + sessionColumns + ` FROM sessions`

	if service != "" {
		countQuery += ` WHERE service_type = $1`
		listQuery += ` WHERE service_type = $1
			ORDER BY started_at DESC, id DESC LIMIT $2 OFFSET $3`

		if err := s.pool.QueryRow(
			ctx, countQuery, service,
		).Scan(&total); err != nil {
			return nil, 0, fmt.Errorf(
				"counting sessions: %w", err,
			)
		}

		rows, err := s.pool.Query(
			ctx, listQuery, service, limit, offset,
		)
		if err != nil {
			return nil, 0, fmt.Errorf(
				"listing sessions: %w", err,
			)
		}
		defer rows.Close()
		sessions, err := scanSessions(rows)
		return sessions, total, err
	}

	listQuery += ` ORDER BY started_at DESC, id DESC LIMIT $1 OFFSET $2`

	if err := s.pool.QueryRow(
		ctx, countQuery,
	).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("counting sessions: %w", err)
	}

	rows, err := s.pool.Query(ctx, listQuery, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("listing sessions: %w", err)
	}
	defer rows.Close()
	sessions, err := scanSessions(rows)
	return sessions, total, err
}

func (s *PgxStore) ActiveSessions(
	ctx context.Context,
) ([]*types.Session, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+sessionColumns+`
		FROM sessions
		WHERE ended_at IS NULL
		ORDER BY started_at DESC`,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"querying active sessions: %w", err,
		)
	}
	defer rows.Close()

	return scanSessions(rows)
}

func (w writer) UpsertAttacker(
	ctx context.Context, a *types.Attacker,
) error {
	_, err := w.db.Exec(ctx, upsertAttacker,
		a.IP, a.FirstSeen, a.LastSeen, a.TotalEvents,
		a.TotalSessions, a.Geo.CountryCode, a.Geo.Country,
		a.Geo.City, a.Geo.Latitude, a.Geo.Longitude,
		a.Geo.ASN, a.Geo.Org,
		a.ThreatScore, a.ToolFamily, orEmpty(a.Tags),
	)
	if err != nil {
		return fmt.Errorf("upserting attacker: %w", err)
	}
	return nil
}

func (s *PgxStore) GetAttacker(
	ctx context.Context, id int64,
) (*types.Attacker, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, ip, first_seen, last_seen, total_events,
			total_sessions, country_code, country, city,
			latitude, longitude, asn, org,
			threat_score, tool_family, tags
		FROM attackers
		WHERE id = $1`,
		id,
	)
	return scanAttacker(row)
}

func (s *PgxStore) GetAttackerByIP(
	ctx context.Context, ip string,
) (*types.Attacker, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, ip, first_seen, last_seen, total_events,
			total_sessions, country_code, country, city,
			latitude, longitude, asn, org,
			threat_score, tool_family, tags
		FROM attackers
		WHERE ip = $1`,
		ip,
	)
	return scanAttacker(row)
}

func (s *PgxStore) TopAttackers(
	ctx context.Context, since time.Time, limit, offset int,
) ([]*types.Attacker, int64, error) {
	var total int64
	if err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM attackers WHERE last_seen >= $1`, since,
	).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("counting attackers: %w", err)
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id, ip, first_seen, last_seen, total_events,
			total_sessions, country_code, country, city,
			latitude, longitude, asn, org,
			threat_score, tool_family, tags
		FROM attackers
		WHERE last_seen >= $1
		ORDER BY threat_score DESC, total_events DESC, id
		LIMIT $2 OFFSET $3`,
		since, limit, offset,
	)
	if err != nil {
		return nil, 0, fmt.Errorf(
			"querying top attackers: %w", err,
		)
	}
	defer rows.Close()

	attackers := []*types.Attacker{}
	for rows.Next() {
		a, err := scanAttackerRow(rows)
		if err != nil {
			return nil, 0, err
		}
		attackers = append(attackers, a)
	}
	return attackers, total, rows.Err()
}

func (s *PgxStore) AddGeoSource(
	ctx context.Context, name string,
) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO geo_sources (name) VALUES ($1)
		ON CONFLICT DO NOTHING`,
		name,
	)
	if err != nil {
		return fmt.Errorf("adding geo source: %w", err)
	}
	return nil
}

func (s *PgxStore) GeoSources(
	ctx context.Context,
) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT name FROM geo_sources ORDER BY name`,
	)
	if err != nil {
		return nil, fmt.Errorf("querying geo sources: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func (w writer) InsertCredential(
	ctx context.Context, c *types.Credential,
) error {
	password := c.Password
	if password != nil {
		password = new(cleanText(*password))
	}

	_, err := w.db.Exec(ctx, `
		INSERT INTO credentials (
			session_id, timestamp, service_type, source_ip,
			username, password, public_key, auth_method, success
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		c.SessionID, c.Timestamp, c.ServiceType.String(),
		c.SourceIP, indexedText(c.Username), password,
		cleanText(c.PublicKey), c.AuthMethod, c.Success,
	)
	if err != nil {
		return fmt.Errorf("inserting credential: %w", err)
	}
	return nil
}

func (w writer) InsertFile(
	ctx context.Context, f *types.CapturedFile,
) error {
	_, err := w.db.Exec(ctx, `
		INSERT INTO captured_files (
			session_id, timestamp, source_ip, service,
			filename, size, sha256, md5, mime_type, content
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9,
			CASE WHEN EXISTS (
				SELECT 1 FROM captured_files
				WHERE sha256 = $7 AND content IS NOT NULL
			) THEN NULL ELSE $10::bytea END
		)`,
		f.SessionID, f.Timestamp, f.SourceIP, f.Service.String(),
		cleanText(f.Filename), f.Size, f.SHA256, f.MD5,
		f.MimeType, f.Content,
	)
	if err != nil {
		return fmt.Errorf("inserting captured file: %w", err)
	}
	return nil
}

func (s *PgxStore) TopUsernames(
	ctx context.Context, limit int,
) ([]CredentialCount, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT username, COUNT(*) as cnt
		FROM credentials
		GROUP BY username
		ORDER BY cnt DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("querying top usernames: %w", err)
	}
	defer rows.Close()
	return scanCredentialCounts(rows)
}

func (s *PgxStore) TopPasswords(
	ctx context.Context, limit int,
) ([]CredentialCount, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT password, COUNT(*) as cnt
		FROM credentials
		WHERE password IS NOT NULL
		GROUP BY password
		ORDER BY cnt DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("querying top passwords: %w", err)
	}
	defer rows.Close()
	return scanCredentialCounts(rows)
}

func scanCredentialCounts(
	rows pgx.Rows,
) ([]CredentialCount, error) {
	var results []CredentialCount
	for rows.Next() {
		var cc CredentialCount
		if err := rows.Scan(&cc.Value, &cc.Count); err != nil {
			return nil, fmt.Errorf("scanning row: %w", err)
		}
		results = append(results, cc)
	}
	return results, rows.Err()
}

func (s *PgxStore) TopPairs(
	ctx context.Context, limit int,
) ([]CredentialPairCount, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT username, password, COUNT(*) as cnt
		FROM credentials
		WHERE password IS NOT NULL
		GROUP BY username, password
		ORDER BY cnt DESC
		LIMIT $1`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("querying top pairs: %w", err)
	}
	defer rows.Close()

	var results []CredentialPairCount
	for rows.Next() {
		var cp CredentialPairCount
		if err := rows.Scan(
			&cp.Username, &cp.Password, &cp.Count,
		); err != nil {
			return nil, fmt.Errorf("scanning row: %w", err)
		}
		results = append(results, cp)
	}
	return results, rows.Err()
}

func (w writer) UpsertIOCs(
	ctx context.Context, iocs []*types.IOC,
) error {
	for _, ioc := range slices.SortedFunc(
		slices.Values(iocs), compareIOCs,
	) {
		_, err := w.db.Exec(ctx, upsertIOC,
			ioc.Type.String(), ioc.Value, ioc.FirstSeen,
			ioc.LastSeen, ioc.SightCount,
			ioc.Confidence, ioc.Source, orEmpty(ioc.Tags),
		)
		if err != nil {
			return fmt.Errorf("upserting iocs: %w", err)
		}
	}
	return nil
}

func compareIOCs(a, b *types.IOC) int {
	return cmp.Or(
		cmp.Compare(a.Type, b.Type), cmp.Compare(a.Value, b.Value),
	)
}

func (s *PgxStore) ListIOCs(
	ctx context.Context, limit, offset int,
) ([]*types.IOC, int64, error) {
	var total int64
	if err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM iocs`,
	).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("counting iocs: %w", err)
	}

	rows, err := s.pool.Query(ctx, `
		SELECT `+iocColumns+`
		FROM iocs
		ORDER BY last_seen DESC, id DESC
		LIMIT $1 OFFSET $2`,
		limit, offset,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("listing iocs: %w", err)
	}
	defer rows.Close()

	iocs, err := scanIOCs(rows)
	return iocs, total, err
}

func (s *PgxStore) ExportIOCs(
	ctx context.Context, kinds ...types.IOCType,
) ([]*types.IOC, error) {
	names := make([]string, len(kinds))
	for i, kind := range kinds {
		names[i] = kind.String()
	}

	rows, err := s.pool.Query(ctx, `
		SELECT `+iocColumns+`
		FROM iocs
		WHERE cardinality($1::text[]) = 0 OR type::text = ANY($1)
		ORDER BY last_seen DESC`,
		names,
	)
	if err != nil {
		return nil, fmt.Errorf("exporting iocs: %w", err)
	}
	defer rows.Close()

	return scanIOCs(rows)
}

func scanIOCs(rows pgx.Rows) ([]*types.IOC, error) {
	iocs := []*types.IOC{}
	for rows.Next() {
		var ioc types.IOC
		var iocType string
		if err := rows.Scan(
			&ioc.ID, &iocType, &ioc.Value,
			&ioc.FirstSeen, &ioc.LastSeen,
			&ioc.SightCount, &ioc.Confidence,
			&ioc.Source, &ioc.Tags,
		); err != nil {
			return nil, fmt.Errorf("scanning ioc: %w", err)
		}
		ioc.Type, _ = types.ParseIOCType(iocType)
		iocs = append(iocs, &ioc)
	}
	return iocs, rows.Err()
}

func (w writer) InsertDetection(
	ctx context.Context, d *types.MITREDetection,
) error {
	_, err := w.db.Exec(ctx, `
		INSERT INTO mitre_detections (
			session_id, technique_id, tactic, confidence,
			source_ip, service_type, evidence, detected_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		d.SessionID, d.TechniqueID, d.Tactic,
		d.Confidence, d.SourceIP,
		d.ServiceType.String(), d.Evidence, d.DetectedAt,
	)
	if err != nil {
		return fmt.Errorf("inserting detection: %w", err)
	}
	return nil
}

func (s *PgxStore) TechniqueHeatmap(
	ctx context.Context, since time.Time,
) ([]TechniqueCount, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT technique_id, tactic, COUNT(*)
		FROM mitre_detections
		WHERE detected_at >= $1
		GROUP BY technique_id, tactic
		ORDER BY COUNT(*) DESC`,
		since,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"querying technique heatmap: %w", err,
		)
	}
	defer rows.Close()

	var results []TechniqueCount
	for rows.Next() {
		var tc TechniqueCount
		if err := rows.Scan(
			&tc.TechniqueID, &tc.Tactic, &tc.Count,
		); err != nil {
			return nil, fmt.Errorf("scanning row: %w", err)
		}
		results = append(results, tc)
	}
	return results, rows.Err()
}

func (s *PgxStore) RecentDetections(
	ctx context.Context, limit int,
) ([]*types.MITREDetection, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, session_id, technique_id, tactic,
			confidence, source_ip, service_type,
			evidence, detected_at
		FROM mitre_detections
		ORDER BY detected_at DESC
		LIMIT $1`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"querying recent detections: %w", err,
		)
	}
	defer rows.Close()

	var detections []*types.MITREDetection
	for rows.Next() {
		var d types.MITREDetection
		var svc string
		if err := rows.Scan(
			&d.ID, &d.SessionID, &d.TechniqueID,
			&d.Tactic, &d.Confidence, &d.SourceIP,
			&svc, &d.Evidence, &d.DetectedAt,
		); err != nil {
			return nil, fmt.Errorf(
				"scanning detection: %w", err,
			)
		}
		d.ServiceType, _ = types.ParseServiceType(svc)
		detections = append(detections, &d)
	}
	return detections, rows.Err()
}

func scanEvents(rows pgx.Rows) ([]*types.Event, error) {
	events := []*types.Event{}
	for rows.Next() {
		var ev types.Event
		var geo types.GeoInfo
		var svc, evt string
		var located bool
		if err := rows.Scan(
			&ev.ID, &ev.SessionID, &ev.SensorID,
			&ev.Timestamp, &ev.ReceivedAt,
			&svc, &evt,
			&ev.SourceIP, &ev.SourcePort, &ev.DestPort,
			&ev.SchemaVersion, &ev.Tags, &ev.ServiceData,
			&located, &geo.CountryCode, &geo.Country, &geo.City,
			&geo.Latitude, &geo.Longitude, &geo.ASN, &geo.Org,
		); err != nil {
			return nil, fmt.Errorf("scanning event: %w", err)
		}
		ev.ServiceType, _ = types.ParseServiceType(svc)
		ev.EventType, _ = types.ParseEventType(evt)
		if located {
			ev.Geo = &geo
		}
		events = append(events, &ev)
	}
	return events, rows.Err()
}

func scanSession(row pgx.Row) (*types.Session, error) {
	var s types.Session
	var svc string
	err := row.Scan(
		&s.ID, &s.SensorID, &s.StartedAt, &s.EndedAt,
		&svc, &s.SourceIP, &s.SourcePort, &s.DestPort,
		&s.ClientVersion, &s.LoginSuccess, &s.Username,
		&s.CommandCount, &s.MITRETechniques,
		&s.ThreatScore, &s.Tags,
	)
	if err != nil {
		return nil, fmt.Errorf("scanning session: %w", err)
	}
	s.ServiceType, _ = types.ParseServiceType(svc)
	return &s, nil
}

func scanSessions(rows pgx.Rows) ([]*types.Session, error) {
	sessions := []*types.Session{}
	for rows.Next() {
		var s types.Session
		var svc string
		if err := rows.Scan(
			&s.ID, &s.SensorID, &s.StartedAt, &s.EndedAt,
			&svc, &s.SourceIP, &s.SourcePort, &s.DestPort,
			&s.ClientVersion, &s.LoginSuccess, &s.Username,
			&s.CommandCount, &s.MITRETechniques,
			&s.ThreatScore, &s.Tags,
		); err != nil {
			return nil, fmt.Errorf("scanning session: %w", err)
		}
		s.ServiceType, _ = types.ParseServiceType(svc)
		sessions = append(sessions, &s)
	}
	return sessions, rows.Err()
}

func scanAttacker(row pgx.Row) (*types.Attacker, error) {
	var a types.Attacker
	err := row.Scan(
		&a.ID, &a.IP, &a.FirstSeen, &a.LastSeen,
		&a.TotalEvents, &a.TotalSessions,
		&a.Geo.CountryCode, &a.Geo.Country, &a.Geo.City,
		&a.Geo.Latitude, &a.Geo.Longitude,
		&a.Geo.ASN, &a.Geo.Org,
		&a.ThreatScore, &a.ToolFamily, &a.Tags,
	)
	if err != nil {
		return nil, fmt.Errorf("scanning attacker: %w", err)
	}
	return &a, nil
}

func scanAttackerRow(
	rows pgx.Rows,
) (*types.Attacker, error) {
	var a types.Attacker
	err := rows.Scan(
		&a.ID, &a.IP, &a.FirstSeen, &a.LastSeen,
		&a.TotalEvents, &a.TotalSessions,
		&a.Geo.CountryCode, &a.Geo.Country, &a.Geo.City,
		&a.Geo.Latitude, &a.Geo.Longitude,
		&a.Geo.ASN, &a.Geo.Org,
		&a.ThreatScore, &a.ToolFamily, &a.Tags,
	)
	if err != nil {
		return nil, fmt.Errorf("scanning attacker: %w", err)
	}
	return &a, nil
}

func orEmpty(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

var _ json.Marshaler = (*types.ServiceType)(nil)
