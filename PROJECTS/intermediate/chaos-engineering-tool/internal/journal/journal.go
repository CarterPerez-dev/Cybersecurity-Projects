/*
©AngelaMos | 2026
journal.go

The journal of all faults, from which khaos can undo them after a crash

Each step of a fault adds one line of JSON. Append() returns only once the line
is on the disk, because the fault comes right after it, and no test notices if
that changes. A line that cannot be read is an error and never left out in
silence, because it may be about a fault. Compact() puts a new file in place of
the old one, so each write first checks that it has the file at the path open.
A line needs an ID and a known phase, or it could replace an earlier entry
and disappear during compaction.

Key exports:
  Journal, Open, Append - The file, and one more line in it
  Record, Phase - A line, with what a revert has to know, and how far it has got
  Outstanding, Settled - Faults that still need a revert, and the others
  Compact, SetAside - Drop settled faults, or move unreadable lines away

Connects to:
  session.go (run), reclaim.go (run) - write the steps, and revert what is left
  workspace.go - opens the journal of the user
  lock_unix.go - lets one process at a time read or write
*/

package journal

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/lock"
)

type Phase string

const (
	PhasePending  Phase = "pending"
	PhaseApplied  Phase = "applied"
	PhaseReverted Phase = "reverted"
	PhaseFailed   Phase = "failed"

	PhaseRenewed Phase = "renewed"
)

const (
	dirMode  = 0o700
	fileMode = 0o600

	writeSuffix = ".write"
	tempSuffix  = ".compacting"
	asideSuffix = ".damaged"

	writeWait = 30 * time.Second
	newline   = '\n'

	errOpen    = "open journal: %w"
	errRead    = "read journal: %w"
	errAppend  = "append to journal: %w"
	errEncode  = "encode journal record: %w"
	errDamaged = "%w: %s line %d: %v"
	errCompact = "compact journal: %w"
	errAside   = "set damaged journal lines aside: %w"
	errPayload = "journal payload: %w"
)

var (
	ErrDamaged = errors.New(
		"the journal contains a line khaos cannot parse, so it may be hiding an outstanding fault",
	)
	ErrNoPayload = errors.New(
		"the journal record carries no payload, so khaos cannot tell what to restore",
	)
)

func NewID() string {
	return rand.Text()
}

type Record struct {
	MutationID string `json:"mutation_id"`
	RunID      string `json:"run_id"`
	LeaseID    string `json:"lease_id"`
	Kind       string `json:"kind"`

	Daemon string `json:"daemon,omitempty"`

	TargetID   string          `json:"target_id"`
	TargetName string          `json:"target_name"`
	Payload    json.RawMessage `json:"payload,omitempty"`
	Phase      Phase           `json:"phase"`
	At         time.Time       `json:"at"`
	ExpiresAt  time.Time       `json:"expires_at,omitempty"`
	Detail     string          `json:"detail,omitempty"`
}

func (r Record) DecodePayload(into any) error {
	if len(r.Payload) == 0 {
		return ErrNoPayload
	}
	if err := json.Unmarshal(r.Payload, into); err != nil {
		return fmt.Errorf(errPayload, err)
	}
	return nil
}

func EncodePayload(from any) (json.RawMessage, error) {
	raw, err := json.Marshal(from)
	if err != nil {
		return nil, fmt.Errorf(errPayload, err)
	}
	return raw, nil
}

func (r Record) Expired(now time.Time) bool {
	if r.ExpiresAt.IsZero() {
		return true
	}
	return now.After(r.ExpiresAt)
}

func (r Record) Outstanding() bool {
	return r.Phase == PhasePending || r.Phase == PhaseApplied ||
		r.Phase == PhaseFailed || r.Phase == PhaseRenewed
}

type Journal struct {
	mu   sync.Mutex
	path string
	file *os.File
}

func Open(path string) (*Journal, error) {
	if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
		return nil, fmt.Errorf(errOpen, err)
	}

	//nolint:gosec // khaos's own state dir, from statedir.Paths
	file, err := os.OpenFile(
		path,
		os.O_CREATE|os.O_RDWR|os.O_APPEND,
		fileMode,
	)
	if err != nil {
		return nil, fmt.Errorf(errOpen, err)
	}

	return &Journal{path: path, file: file}, nil
}

func (j *Journal) Path() string {
	return j.path
}

func holdWrites(path string) (func(), error) {
	ctx, cancel := context.WithTimeout(context.Background(), writeWait)
	defer cancel()
	held, err := lock.AcquireContext(ctx, path+writeSuffix)
	if err != nil {
		return nil, err
	}

	return func() { _ = held.Release() }, nil
}

func (j *Journal) Append(record Record) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	release, err := holdWrites(j.path)
	if err != nil {
		return fmt.Errorf(errAppend, err)
	}
	defer release()
	if err := j.refresh(); err != nil {
		return err
	}
	if record.At.IsZero() {
		record.At = time.Now().UTC()
	}

	line, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf(errEncode, err)
	}

	cutOff, err := j.cutOff()
	if err != nil {
		return fmt.Errorf(errAppend, err)
	}
	if cutOff {
		line = append([]byte{newline}, line...)
	}

	if _, err := j.file.Write(append(line, newline)); err != nil {
		return fmt.Errorf(errAppend, err)
	}

	return j.file.Sync()
}

func (j *Journal) cutOff() (bool, error) {
	info, err := j.file.Stat()
	if err != nil || info.Size() == 0 {
		return false, err
	}

	var last [1]byte
	if _, err := j.file.ReadAt(last[:], info.Size()-1); err != nil {
		return false, err
	}

	return last[0] != newline, nil
}

func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.file.Close()
}

func (j *Journal) refresh() error {
	opened, err := j.file.Stat()
	if err != nil {
		return err
	}
	current, err := os.Stat(j.path)
	if err == nil && os.SameFile(opened, current) {
		return nil
	}
	if err != nil {
		return err
	}
	reopened, err := Open(j.path)
	if err != nil {
		return err
	}
	_ = j.file.Close()
	j.file = reopened.file
	return nil
}

func Replay(path string) ([]Record, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	release, err := holdWrites(path)
	if err != nil {
		return nil, err
	}
	defer release()

	records, _, err := replay(path)

	return records, err
}

func decodeRecord(line []byte) (Record, error) {
	var record Record
	if err := json.Unmarshal(line, &record); err != nil {
		return Record{}, err
	}
	if record.MutationID == "" {
		return Record{}, errors.New("missing mutation_id")
	}
	if record.Phase != PhaseReverted && !record.Outstanding() {
		return Record{}, errors.New("missing or unknown phase")
	}
	return record, nil
}

func replay(path string) ([]Record, [][]byte, error) {
	//nolint:gosec // khaos's own journal, from statedir.Paths
	body, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf(errRead, err)
	}

	var (
		records []Record
		damaged [][]byte
		damage  error
	)

	for index, line := range bytes.Split(body, []byte{newline}) {
		if len(line) == 0 {
			continue
		}

		record, err := decodeRecord(line)
		if err != nil {
			damaged = append(damaged, line)
			if damage == nil {
				damage = fmt.Errorf(
					errDamaged, ErrDamaged, path, index+1, err,
				)
			}
			continue
		}

		records = append(records, record)
	}

	return records, damaged, damage
}

func Outstanding(path string) ([]Record, error) {
	records, damage := Replay(path)
	return outstanding(records), damage
}

func Settled(path string) ([]string, error) {
	records, err := Replay(path)
	if err != nil {
		return nil, err
	}

	seen := make(map[string]bool, len(records))
	for _, record := range outstanding(records) {
		seen[record.MutationID] = true
	}

	out := []string{}
	for _, record := range records {
		if !seen[record.MutationID] {
			seen[record.MutationID] = true
			out = append(out, record.MutationID)
		}
	}

	return out, nil
}

func outstanding(records []Record) []Record {
	latest := make(map[string]Record, len(records))
	order := make([]string, 0, len(records))
	settled := make(map[string]bool, len(records))

	for _, record := range records {
		if _, seen := latest[record.MutationID]; !seen {
			order = append(order, record.MutationID)
		}

		switch record.Phase {
		case PhaseReverted:
			settled[record.MutationID] = true
		case PhaseApplied, PhaseFailed:
			delete(settled, record.MutationID)
		case PhasePending, PhaseRenewed:
		}

		latest[record.MutationID] = record
	}

	out := make([]Record, 0, len(order))
	for _, id := range order {
		if settled[id] {
			continue
		}
		if record := latest[id]; record.Outstanding() {
			out = append(out, record)
		}
	}

	return out
}

func Compact(path string) error {
	release, err := holdWrites(path)
	if err != nil {
		return err
	}
	defer release()
	records, _, err := replay(path)
	if err != nil {
		return err
	}

	return rewrite(path, outstanding(records))
}

func SetAside(path string) (string, error) {
	release, err := holdWrites(path)
	if err != nil {
		return "", err
	}
	defer release()
	records, damaged, err := replay(path)
	if err != nil && !errors.Is(err, ErrDamaged) {
		return "", err
	}
	if len(damaged) == 0 || len(outstanding(records)) > 0 {
		return "", nil
	}

	aside := path + asideSuffix
	lines := append(bytes.Join(damaged, []byte{newline}), newline)
	if err := save(aside, os.O_APPEND, lines); err != nil {
		return "", fmt.Errorf(errAside, err)
	}
	if err := rewrite(path, records); err != nil {
		return "", err
	}

	return aside, nil
}

func rewrite(path string, records []Record) error {
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	for _, record := range records {
		if err := encoder.Encode(record); err != nil {
			return fmt.Errorf(errCompact, err)
		}
	}

	temp := path + tempSuffix
	if err := save(temp, os.O_TRUNC, body.Bytes()); err != nil {
		_ = os.Remove(temp)
		return fmt.Errorf(errCompact, err)
	}

	return os.Rename(temp, path)
}

func save(path string, mode int, content []byte) error {
	//nolint:gosec // a file beside khaos's own journal
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|mode, fileMode)
	if err != nil {
		return err
	}
	_, err = file.Write(content)

	return errors.Join(err, file.Sync(), file.Close())
}

func ShortDaemon(id string) string {
	if len(id) <= shortDaemonLength {
		return id
	}
	return id[:shortDaemonLength]
}

const shortDaemonLength = 12
