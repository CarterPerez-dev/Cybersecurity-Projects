/*
©AngelaMos | 2026
write.go

Writes run.json, events.jsonl and the report files of a run

A file is written under another name in its own folder, synced to the disk and
then renamed, so that nobody reads half of it. It has to be that folder, because
a rename does not work across filesystems. The events are saved first, because
the record has their hash. No test covers the folder, the sync or this order.
khaos has only the rights of the user who picks the path, so it refuses none.

Key exports:
  Write, WriteRecord - Both files of a run, or only run.json again
  Event, EventsOf - A line of events.jsonl, and all lines of a run
  Encode - The JSON of a record, for the file and for stdout
  WriteFile, PrivateMode, MetricsMode - Any other file, and who may read it

Connects to:
  record.go - has the record, the file names and the windows
  read.go, history.go - check the hash, and find a run that was cut off here
  emit.go - writes all files at the end of a run
*/

package record

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/CarterPerez-dev/khaos/internal/experiment"
	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const (
	dirMode = 0o755

	PrivateMode = 0o600

	MetricsMode = 0o644

	tempPattern = ".khaos-*"

	errWriteDir  = "create the directory for the run record: %w"
	errWriteFile = "write %s: %w"
	errEncode    = "encode the run record: %w"
)

type Event struct {
	At          string `json:"at"`
	Window      string `json:"window"`
	Stream      string `json:"stream"`
	Credential  string `json:"credential"`
	Disposition string `json:"disposition"`
	Status      int    `json:"status,omitempty"`
	LatencyMS   int64  `json:"latency_ms"`
	Detail      string `json:"detail,omitempty"`
}

func Write(dir string, rec Record, events []Event) (Record, error) {
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return rec, fmt.Errorf(errWriteDir, err)
	}

	encoded, err := encodeEvents(events)
	if err != nil {
		return rec, err
	}

	if err := writeAtomic(
		filepath.Join(dir, EventsFile),
		encoded,
		PrivateMode,
	); err != nil {
		return rec, fmt.Errorf(errWriteFile, EventsFile, err)
	}

	sum := sha256.Sum256(encoded)

	rec.Events = &Events{
		File:   EventsFile,
		SHA256: hex.EncodeToString(sum[:]),
		Count:  len(events),
	}

	return rec, WriteRecord(dir, rec)
}

func WriteRecord(dir string, rec Record) error {
	body, err := Encode(rec)
	if err != nil {
		return err
	}

	if err := writeAtomic(
		filepath.Join(dir, RecordFile),
		body,
		PrivateMode,
	); err != nil {
		return fmt.Errorf(errWriteFile, RecordFile, err)
	}

	return nil
}

func Encode(rec Record) ([]byte, error) {
	buffer := &writeBuffer{}

	encoder := json.NewEncoder(buffer)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)

	if err := encoder.Encode(rec); err != nil {
		return nil, fmt.Errorf(errEncode, err)
	}

	return buffer.bytes, nil
}

type writeBuffer struct {
	bytes []byte
}

func (b *writeBuffer) Write(p []byte) (int, error) {
	b.bytes = append(b.bytes, p...)
	return len(p), nil
}

func encodeEvents(events []Event) ([]byte, error) {
	buffer := &writeBuffer{}

	encoder := json.NewEncoder(buffer)
	encoder.SetEscapeHTML(false)

	for _, event := range events {
		if err := encoder.Encode(event); err != nil {
			return nil, fmt.Errorf(errEncode, err)
		}
	}

	return buffer.bytes, nil
}

func writeAtomic(path string, body []byte, mode os.FileMode) error {
	path = filepath.Clean(path)
	dir := filepath.Dir(path)

	temp, err := os.CreateTemp(dir, tempPattern)
	if err != nil {
		return err
	}

	name := temp.Name()

	defer func() { _ = os.Remove(name) }()

	if err := temp.Chmod(mode); err != nil {
		_ = temp.Close()
		return err
	}

	if _, err := temp.Write(body); err != nil {
		_ = temp.Close()
		return err
	}

	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}

	if err := temp.Close(); err != nil {
		return err
	}

	//nolint:gosec // the operator's own --record destination, cleaned above;
	return os.Rename(name, path)
}

func EventsOf(observation experiment.Observation) []Event {
	out := []Event{}

	for _, phase := range Phases(observation) {
		out = append(out, eventsOfWindow(phase.Name, phase.Window)...)
	}

	return out
}

func eventsOfWindow(window string, from probe.Window) []Event {
	out := []Event{}

	for _, named := range []struct {
		name   string
		stream probe.Stream
	}{
		{"valid", from.Valid},
		{"invalid", from.Invalid},
		{"revoked", from.Revoked},
		{"forged", from.Forged},
	} {
		for _, outcome := range named.stream.Outcomes {
			out = append(out, Event{
				At:          outcome.At.UTC().Format(timeLayout),
				Window:      window,
				Stream:      named.name,
				Credential:  string(outcome.Credential),
				Disposition: string(outcome.Disposition),
				Status:      outcome.Status,
				LatencyMS:   outcome.LatencyMS,
				Detail:      outcome.Detail,
			})
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		return out[i].At < out[j].At
	})

	return out
}

func WriteFile(path string, body []byte, mode os.FileMode) error {
	dir := filepath.Dir(filepath.Clean(path))

	if err := os.MkdirAll(dir, dirMode); err != nil {
		return fmt.Errorf(errWriteDir, err)
	}

	if err := writeAtomic(path, body, mode); err != nil {
		return fmt.Errorf(errWriteFile, filepath.Base(path), err)
	}

	return nil
}
