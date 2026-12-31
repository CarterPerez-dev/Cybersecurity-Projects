/*
©AngelaMos | 2026
index_test.go

Tests that the catalog has what the detector reports and the README lists

The events of the first test trigger every rule there is. A new rule needs one
there too, or no test notices that its technique is missing in the catalog. Its
detections would be stored without a tactic.

Tests:
  The catalog has every technique that is reported, and no other
  The README has the same techniques and tactics, and counts them right

Connects to:
  index.go, detector.go - the code under test
  detector_test.go - has testEvent() and testCommandEvent()
  README.md - has the table and the numbers
*/

package mitre

import (
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/pkg/types"
)

func techniqueIDs(techniques []*Technique) []string {
	ids := make([]string, len(techniques))
	for i, t := range techniques {
		ids[i] = t.ID
	}
	return ids
}

func TestCatalogHoldsWhatTheDetectorReports(t *testing.T) {
	d := NewDetector()
	events := []*types.Event{
		testEvent(types.EventConnect, types.ServiceSSH),
		testEvent(types.EventConnect, types.ServiceFTP),
		testEvent(types.EventRequest, types.ServiceHTTP),
		testEvent(types.EventScan, types.ServiceSMB),
		testEvent(types.EventExploit, types.ServiceRedis),
		testEvent(types.EventFileUpload, types.ServiceFTP),
		testCommandEvent("uname -a; ls /; ip addr; ps aux"),
		testCommandEvent("crontab -l; ./xmrig"),
	}
	for range bruteForceThreshold {
		events = append(events, testEvent(
			types.EventLoginSuccess, types.ServiceSSH,
		))
	}

	var reported []string
	for _, ev := range events {
		for _, detection := range d.Detect(ev) {
			assert.NotEmpty(t, detection.Tactic, detection.TechniqueID)
			reported = append(reported, detection.TechniqueID)
		}
	}
	slices.Sort(reported)

	listed := techniqueIDs(NewIndex().All())
	slices.Sort(listed)
	assert.Equal(t, slices.Compact(reported), listed)
}

func TestReadmeListsTheCatalog(t *testing.T) {
	content, err := os.ReadFile("../../README.md")
	require.NoError(t, err)
	readme := string(content)
	index := NewIndex()

	_, section, found := strings.Cut(readme, "## MITRE ATT&CK Coverage\n")
	require.True(t, found)
	section, _, _ = strings.Cut(section, "\n## ")

	documented := make(map[string][]string)
	for _, row := range regexp.MustCompile(
		`(?m)^\| ([A-Z][\w ]+) \| (T\d.*) \|$`,
	).FindAllStringSubmatch(section, -1) {
		tactic := strings.ReplaceAll(strings.ToLower(row[1]), " ", "-")
		documented[tactic] = strings.Split(row[2], ", ")
	}
	require.Len(t, documented, len(index.Tactics()))
	for _, tactic := range index.Tactics() {
		assert.ElementsMatch(t,
			techniqueIDs(index.ByTactic(tactic)), documented[tactic], tactic,
		)
	}

	for pattern, want := range map[string]int{
		`(\d+)[ _](?:MITRE ATT&CK )?[Tt]echniques`: len(index.All()),
		`(\d+) tactics`: len(index.Tactics()),
	} {
		claims := regexp.MustCompile(pattern).
			FindAllStringSubmatch(readme, -1)
		require.NotEmpty(t, claims, pattern)
		for _, claim := range claims {
			assert.Equal(t, strconv.Itoa(want), claim[1], claim[0])
		}
	}
}
