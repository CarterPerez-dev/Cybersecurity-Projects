/*
©AngelaMos | 2026
recorder_test.go

Tests for the recordings of SSH sessions in the asciicast format

Most of them read Bytes(), which nothing but these tests calls. Of a file from
Save() only the header is checked here. server_test.go (sshd) reads whole files.

Tests:
  A recording has a header, and one frame for each output, input and new size
  The header has the size at the start, and later ones are frames
  A recording stops at its limit, and its last frame says so
  The times of the frames never go back

Connects to:
  recorder.go - the code under test
  constants.go - DefaultMaxRecordingSize is the limit
*/

package session

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
)

func TestNewRecorderInitialState(t *testing.T) {
	rec := NewRecorder("sess-001", "10.0.0.1", "sensor-01", 80, 24)
	assert.Equal(t, 0, rec.EventCount())
}

func TestWriteOutputAndInput(t *testing.T) {
	rec := NewRecorder("sess-001", "10.0.0.1", "sensor-01", 80, 24)

	rec.WriteOutput([]byte("hello"))
	rec.WriteInput([]byte("ls\n"))

	assert.Equal(t, 2, rec.EventCount())
}

func TestBytesProducesValidAsciicast(t *testing.T) {
	rec := NewRecorder("sess-001", "10.0.0.1", "sensor-01", 80, 24)
	rec.WriteOutput([]byte("$ "))
	rec.WriteInput([]byte("whoami\n"))
	rec.WriteOutput([]byte("root\n"))

	data, err := rec.Bytes()
	require.NoError(t, err)

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	require.GreaterOrEqual(t, len(lines), 4)

	var header map[string]any
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &header))
	assert.InDelta(t, float64(2), header["version"], 0)
	assert.InDelta(t, float64(80), header["width"], 0)
	assert.InDelta(t, float64(24), header["height"], 0)

	for _, line := range lines[1:] {
		var event []any
		require.NoError(t, json.Unmarshal([]byte(line), &event))
		require.Len(t, event, 3)
	}
}

func TestSaveCreatesFile(t *testing.T) {
	dir := t.TempDir()
	rec := NewRecorder("sess-001", "10.0.0.1", "sensor-01", 80, 24)
	rec.WriteOutput([]byte("hello"))

	path, err := rec.Save(dir)
	require.NoError(t, err)
	assert.True(t, strings.HasSuffix(path, ".cast"))

	content, err := os.ReadFile(path)
	require.NoError(t, err)

	var header map[string]any
	firstLine := strings.SplitN(string(content), "\n", 2)[0]
	require.NoError(t, json.Unmarshal([]byte(firstLine), &header))
	assert.InDelta(t, float64(2), header["version"], 0)
}

func TestResizeEvent(t *testing.T) {
	rec := NewRecorder("sess-001", "10.0.0.1", "sensor-01", 80, 24)
	rec.Resize(120, 40)

	data, err := rec.Bytes()
	require.NoError(t, err)

	assert.Contains(t, string(data), "120x40")
}

func TestHeaderHoldsTheSizeAtTheStart(t *testing.T) {
	rec := NewRecorder("sess-001", "10.0.0.1", "sensor-01", 80, 24)
	rec.Resize(120, 40)
	rec.WriteOutput([]byte("$ "))
	rec.Resize(100, 30)

	data, err := rec.Bytes()
	require.NoError(t, err)

	header, frames, _ := strings.Cut(string(data), "\n")
	assert.Contains(t, header, `"width":120,"height":40`)
	assert.Contains(t, frames, `"r","120x40"`)
	assert.Contains(t, frames, `"r","100x30"`)
}

func TestRecordingStopsAtTheSizeLimit(t *testing.T) {
	line := []byte(strings.Repeat("x", 1023) + "\n")
	tests := []struct {
		name   string
		record func(rec *Recorder)
	}{
		{"output", func(rec *Recorder) { rec.WriteOutput(line) }},
		{"input", func(rec *Recorder) { rec.WriteInput(line) }},
		{"tiny frames", func(rec *Recorder) { rec.WriteOutput(line[:1]) }},
		{"resizes", func(rec *Recorder) { rec.Resize(80, 24) }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := NewRecorder("sess-001", "10.0.0.1", "sensor-01", 80, 24)
			for range 2 * config.DefaultMaxRecordingSize / frameOverhead {
				tt.record(rec)
			}

			data, err := rec.Bytes()
			require.NoError(t, err)
			assert.Less(t, len(data), config.DefaultMaxRecordingSize)

			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			var last []any
			require.NoError(t, json.Unmarshal(
				[]byte(lines[len(lines)-1]), &last,
			))
			assert.Equal(t, "o", last[1])
			assert.Contains(t, last[2], "recording truncated")
			assert.Equal(t, 1, strings.Count(
				string(data), "recording truncated",
			))
		})
	}
}

func TestEventOrdering(t *testing.T) {
	rec := NewRecorder("sess-001", "10.0.0.1", "sensor-01", 80, 24)
	rec.WriteOutput([]byte("one"))
	rec.WriteOutput([]byte("two"))
	rec.WriteOutput([]byte("three"))

	data, err := rec.Bytes()
	require.NoError(t, err)

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")

	var prevTime float64
	for _, line := range lines[1:] {
		var event []any
		require.NoError(t, json.Unmarshal([]byte(line), &event))
		ts, ok := event[0].(float64)
		require.True(t, ok)
		assert.GreaterOrEqual(t, ts, prevTime)
		prevTime = ts
	}
}
