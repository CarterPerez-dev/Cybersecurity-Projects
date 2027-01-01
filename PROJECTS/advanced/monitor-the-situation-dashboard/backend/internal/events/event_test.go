/*
©AngelaMos | 2026
event_test.go

Tests for the events and their topics

Tests:
  The topic, the source and the time of an event survive a trip through JSON
  IsValid accepts every topic in AllTopics and refuses an unknown one
  AllTopics has the topics that the sources of the backend send, and no other

Connects to:
  event.go, topic.go - the code under test
  collectors - their sources are searched for what they send
*/

package events_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

func TestEvent_JSONRoundTrip(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	original := events.Event{
		Topic:     events.TopicHeartbeat,
		Timestamp: now,
		Source:    "heartbeat",
		Payload:   map[string]any{"ts": now.Format(time.RFC3339Nano)},
	}

	raw, err := json.Marshal(original)
	require.NoError(t, err)

	var decoded events.Event
	require.NoError(t, json.Unmarshal(raw, &decoded))

	require.Equal(t, original.Topic, decoded.Topic)
	require.Equal(t, original.Source, decoded.Source)
	require.True(t, original.Timestamp.Equal(decoded.Timestamp))
}

func TestTopic_IsValid(t *testing.T) {
	require.True(t, events.TopicHeartbeat.IsValid())
	require.True(t, events.TopicCVENew.IsValid())
	require.False(t, events.Topic("bogus").IsValid())
}

func TestAllTopics_AllValid(t *testing.T) {
	all := events.AllTopics()
	require.NotEmpty(t, all)
	for _, top := range all {
		require.True(t, top.IsValid(), "topic %q should be valid", top)
	}
}

var (
	declaration = regexp.MustCompile(`(?m)^\t(Topic\w+) +Topic = "(\w+)"$`)
	sending     = regexp.MustCompile(
		`events\.Event\{\s+Topic: +events\.(Topic\w+),`)
)

func TestAllTopics_AreThoseThatTheBackendSends(t *testing.T) {
	declared, err := os.ReadFile("topic.go")
	require.NoError(t, err)
	topics := map[string]events.Topic{}
	for _, match := range declaration.FindAllStringSubmatch(
		string(declared), -1) {
		topics[match[1]] = events.Topic(match[2])
	}

	sources, sent := os.DirFS(".."), []events.Topic{}
	require.NoError(t, fs.WalkDir(sources, ".",
		func(path string, _ fs.DirEntry, err error) error {
			if err != nil || !strings.HasSuffix(path, ".go") ||
				strings.HasSuffix(path, "_test.go") {
				return err
			}
			source, err := fs.ReadFile(sources, path)
			for _, match := range sending.FindAllStringSubmatch(
				string(source), -1) {
				sent = append(sent, topics[match[1]])
			}
			return err
		}))
	require.ElementsMatch(t, events.AllTopics(), sent)
}
