/*
©AngelaMos | 2026
types_test.go

Tests for severities as a flag value and for counting findings

TestTally has a different number of findings for each severity, so counters
that are mixed up cannot go unnoticed.

Tests:
  Every severity name is accepted, in upper or lower case
  Other text is an error and leaves the value as it was
  Each finding is counted under its own severity

Connects to:
  types.go - the code under test
*/

package types

import "testing"

func TestSeverity_Set(t *testing.T) {
	tests := []struct {
		name string
		want Severity
	}{
		{"info", SeverityInfo},
		{"low", SeverityLow},
		{"medium", SeverityMedium},
		{"high", SeverityHigh},
		{"critical", SeverityCritical},
		{"HIGH", SeverityHigh},
		{"High", SeverityHigh},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Severity(-1)
			if err := got.Set(tt.name); err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("Set(%q) = %d, want %d", tt.name, got, tt.want)
			}
		})
	}
}

func TestSeverity_SetRejectsUnknownNames(t *testing.T) {
	for _, name := range []string{"", "hgih", "3", "high "} {
		t.Run(name, func(t *testing.T) {
			got := SeverityLow
			if err := got.Set(name); err == nil {
				t.Errorf("Set(%q) was accepted as %s", name, got)
			}
			if got != SeverityLow {
				t.Errorf("Set(%q) changed the value to %s", name, got)
			}
		})
	}
}

func TestTally(t *testing.T) {
	var findings []Finding
	for severity := range SeverityCritical + 1 {
		for range severity + 1 {
			findings = append(findings, Finding{Severity: severity})
		}
	}

	want := SeverityCount{
		Info: 1, Low: 2, Medium: 3, High: 4, Critical: 5,
	}
	if got := Tally(findings); got != want {
		t.Errorf("Tally = %+v, want %+v", got, want)
	}
}
