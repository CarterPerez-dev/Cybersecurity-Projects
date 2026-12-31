/*
©AngelaMos | 2026
repository.go

Repository interfaces for all persistent data access

Defines the contracts that the pgx implementation fulfills. Each
interface is scoped to a single domain: sensors, events, sessions,
attackers, sources of locations, credentials, captured files, IOCs, and
MITRE detections. Store joins them all, and the API is built on it. The
other consumers depend on small interfaces of their own, and only
serve.go names the concrete implementation. Methods that return one page
of a list also return the size of the whole list.
*/

package store

import (
	"context"
	"time"

	"github.com/CarterPerez-dev/hive/pkg/types"
)

type SensorRepository interface {
	UpsertSensor(
		ctx context.Context, sensor *types.Sensor,
	) error
}

type EventRepository interface {
	InsertEvent(ctx context.Context, ev *types.Event) error
	InsertBatch(
		ctx context.Context, evs []*types.Event,
	) error
	ListEvents(
		ctx context.Context, ip string, limit, offset int,
	) ([]*types.Event, int64, error)
	ListSessionEvents(
		ctx context.Context, sessionID string, limit, offset int,
	) ([]*types.Event, int64, error)
	CountByService(
		ctx context.Context, since time.Time,
	) (map[types.ServiceType]int64, error)
	CountByCountry(
		ctx context.Context, since time.Time,
	) (map[string]int64, error)
	TotalCount(ctx context.Context) (int64, error)
}

type SessionRepository interface {
	SaveSession(
		ctx context.Context, s *types.Session,
	) error
	GetSession(
		ctx context.Context, id string,
	) (*types.Session, error)
	ListSessions(
		ctx context.Context,
		service string,
		limit, offset int,
	) ([]*types.Session, int64, error)
	ActiveSessions(
		ctx context.Context,
	) ([]*types.Session, error)
}

type AttackerRepository interface {
	UpsertAttacker(
		ctx context.Context, a *types.Attacker,
	) error
	GetAttacker(
		ctx context.Context, id int64,
	) (*types.Attacker, error)
	GetAttackerByIP(
		ctx context.Context, ip string,
	) (*types.Attacker, error)
	TopAttackers(
		ctx context.Context, since time.Time, limit, offset int,
	) ([]*types.Attacker, int64, error)
}

type GeoSourceRepository interface {
	AddGeoSource(ctx context.Context, name string) error
	GeoSources(ctx context.Context) ([]string, error)
}

type CredentialRepository interface {
	InsertCredential(
		ctx context.Context, c *types.Credential,
	) error
	TopUsernames(
		ctx context.Context, limit int,
	) ([]CredentialCount, error)
	TopPasswords(
		ctx context.Context, limit int,
	) ([]CredentialCount, error)
	TopPairs(
		ctx context.Context, limit int,
	) ([]CredentialPairCount, error)
}

type FileRepository interface {
	InsertFile(
		ctx context.Context, f *types.CapturedFile,
	) error
}

type IOCRepository interface {
	UpsertIOCs(ctx context.Context, iocs []*types.IOC) error
	ListIOCs(
		ctx context.Context, limit, offset int,
	) ([]*types.IOC, int64, error)
	ExportIOCs(
		ctx context.Context, kinds ...types.IOCType,
	) ([]*types.IOC, error)
}

type MITRERepository interface {
	InsertDetection(
		ctx context.Context, d *types.MITREDetection,
	) error
	TechniqueHeatmap(
		ctx context.Context, since time.Time,
	) ([]TechniqueCount, error)
	RecentDetections(
		ctx context.Context, limit int,
	) ([]*types.MITREDetection, error)
}

type CredentialCount struct {
	Value string
	Count int64
}

type CredentialPairCount struct {
	Username string
	Password string
	Count    int64
}

type TechniqueCount struct {
	TechniqueID string
	Tactic      string
	Count       int64
}

type Store interface {
	SensorRepository
	EventRepository
	SessionRepository
	AttackerRepository
	GeoSourceRepository
	CredentialRepository
	FileRepository
	IOCRepository
	MITRERepository
	Ping(ctx context.Context) error
	Close()
}
