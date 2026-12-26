/*
©AngelaMos | 2026
finding_test.go

Tests: finding IDs, titles, and target names

Tests:
  TestFinding_ID - the same issue keeps its ID, and two issues that differ
only in what they name do not share one
  TestNew_LongTitle - cut at the limit, but not within a character
  TestTarget_String - IDs as short as docker ps and docker images show them

Connects to:
  finding.go - under test
*/

package finding

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFinding_ID(t *testing.T) {
	target := Target{Type: TargetContainer, Name: "web", ID: "abc"}
	added := func(capability string) *Finding {
		title := "Critical capability added: " + capability
		return New("CIS-5.4", title, SeverityCritical, target)
	}
	at := func(line int) *Location {
		return &Location{Path: "compose.yml", Line: line}
	}

	assert.Equal(t, added("SYS_ADMIN").ID, added("SYS_ADMIN").ID)
	assert.NotEqual(t, added("SYS_ADMIN").ID, added("SYS_PTRACE").ID)

	assert.Equal(
		t,
		added("SYS_ADMIN").WithLocation(at(4)).ID,
		added("SYS_ADMIN").WithLocation(at(4)).ID,
	)
	assert.NotEqual(
		t,
		added("SYS_ADMIN").WithLocation(at(4)).ID,
		added("SYS_ADMIN").WithLocation(at(5)).ID,
	)
	assert.NotEqual(
		t,
		added("SYS_ADMIN").WithLocation(at(4)).ID,
		added("SYS_PTRACE").WithLocation(at(4)).ID,
	)
}

func TestNew_LongTitle(t *testing.T) {
	const twoBytes = "é"
	longest := strings.Repeat("a", maxTitleLength)
	accents := strings.Repeat(twoBytes, maxTitleLength/2-1)

	for title, want := range map[string]string{
		longest:                        longest,
		longest + "b":                  longest + "...",
		"a" + accents + twoBytes + "b": "a" + accents + "...",
	} {
		f := New("CIS-4.10", title, SeverityHigh, Target{})
		assert.Equal(t, want, f.Title)
	}
}

func TestTarget_String(t *testing.T) {
	digest := strings.Repeat("4bcff63911fcb444", 4)

	for want, target := range map[string]Target{
		"container:web (4bcff63911fc)": {TargetContainer, "web", digest},
		"image:web:1.4 (4bcff63911fc)": {
			TargetImage, "web:1.4", "sha256:" + digest,
		},
		"daemon:docker (short)":   {TargetDaemon, "docker", "short"},
		"compose:docker/prod.yml": {TargetCompose, "docker/prod.yml", ""},
	} {
		assert.Equal(t, want, target.String())
	}
}
