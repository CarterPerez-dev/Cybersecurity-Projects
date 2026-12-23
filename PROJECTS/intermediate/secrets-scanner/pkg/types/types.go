/*
©AngelaMos | 2026
types.go

Core domain types shared across the entire scanner

Defines all shared data structures: Rule (pattern + metadata for a detection
rule), Chunk (a slice of file or commit content to scan), Finding (a confirmed
secret with location and severity), and ScanResult (aggregate output of a full
scan run). Also defines the SecretType, Severity, and HIBPStatus enums used
to classify findings.

Rule.SecretGroup is the first capture group that can hold the secret. A pattern
with alternatives has one group for each, from that number on, and the group
that took part in the match is the one used. A group with a name can hold code
instead of a secret, such as a call, and the detector drops that.

A secret has to reach Entropy if the rule has it. Where the rule has MixedEntropy
as well, that is enough for a secret of at least 8 characters with a letter and a
digit in it, unless it is the name of a field such as password2.

A rule only looks at lines with one of its keywords. With KeywordsAreContext it
looks at every line of a chunk that has one. A rule that is a LastResort does not
report what another rule found on the same line.

The name of a value can be up to LinesAbove lines above it, and so can the
command of an option. Chunk.Above has as many lines of the chunk before. They
are only read for that, and not searched again.

CommitIndex is the position of the commit in a history scan, where parents come
before their children. Dates cannot take its place: commits of one rebase share
a second, and a clock can be wrong. It is 0 for everything outside of a history
scan.

Inexact marks what comes from a file that is not text in a single encoding, such
as a database or a script with UTF-16 in the middle. It is searched as well as
possible, but a secret from it can have a wrong letter or one too many. So if no
breach list has it, that says nothing about the real one.

ScanResult.Warnings says what keeps the result from being complete, such as
files that could not be read and breach lookups that failed.

Connects to:
  rules/registry.go - stores and retrieves Rule values
  engine/detector.go - produces Finding values from Chunk inputs
  engine/pipeline.go - returns ScanResult after aggregating findings
  reporter/*.go - reads ScanResult and Finding for output
  hibp/client.go - reads and sets HIBPStatus on findings
*/

package types

import (
	"regexp"
	"time"
)

type SecretType int

const (
	SecretTypePassword SecretType = iota
	SecretTypeAPIKey
	SecretTypeToken
	SecretTypePrivateKey
	SecretTypeConnectionString
	SecretTypeGenericHighEntropy
)

func (s SecretType) String() string {
	switch s {
	case SecretTypePassword:
		return "password"
	case SecretTypeAPIKey:
		return "api-key"
	case SecretTypeToken:
		return "token"
	case SecretTypePrivateKey:
		return "private-key"
	case SecretTypeConnectionString:
		return "connection-string"
	case SecretTypeGenericHighEntropy:
		return "generic-high-entropy"
	default:
		return "unknown"
	}
}

type Severity int

const (
	SeverityCritical Severity = iota
	SeverityHigh
	SeverityMedium
	SeverityLow
)

func (s Severity) String() string {
	switch s {
	case SeverityCritical:
		return "CRITICAL"
	case SeverityHigh:
		return "HIGH"
	case SeverityMedium:
		return "MEDIUM"
	case SeverityLow:
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

func ParseSeverity(s string) Severity {
	switch s {
	case "CRITICAL", "critical":
		return SeverityCritical
	case "HIGH", "high":
		return SeverityHigh
	case "MEDIUM", "medium":
		return SeverityMedium
	case "LOW", "low":
		return SeverityLow
	default:
		return SeverityLow
	}
}

func (s Severity) Rank() int {
	return int(s)
}

type HIBPStatus int

const (
	HIBPUnchecked HIBPStatus = iota
	HIBPBreached
	HIBPClean
	HIBPSkipped
	HIBPError
)

func (h HIBPStatus) String() string {
	switch h {
	case HIBPUnchecked:
		return "unchecked"
	case HIBPBreached:
		return "breached"
	case HIBPClean:
		return "clean"
	case HIBPSkipped:
		return "skipped"
	case HIBPError:
		return "error"
	default:
		return "unchecked"
	}
}

const MinStopwordLength = 4

type Allowlist struct {
	Paths     []*regexp.Regexp
	Values    []*regexp.Regexp
	Stopwords []string
}

type Rule struct {
	ID                 string
	Description        string
	Severity           Severity
	Keywords           []string
	KeywordsAreContext bool
	Pattern            *regexp.Regexp
	SecretGroup        int
	Entropy            *float64
	MixedEntropy       *float64
	LastResort         bool
	Allowlist          Allowlist
	SecretType         SecretType
}

const LinesAbove = 10

type Chunk struct {
	Content     string
	Above       string
	FilePath    string
	LineStart   int
	CommitSHA   string
	CommitIndex int
	Author      string
	CommitDate  time.Time
	Inexact     bool
}

type Finding struct {
	RuleID      string
	Description string
	Severity    Severity
	SecretType  SecretType
	Match       string
	Secret      string //nolint:gosec
	OrSecrets   []string
	Entropy     float64
	FilePath    string
	LineNumber  int
	LineContent string
	CommitSHA   string
	CommitIndex int
	Author      string
	CommitDate  time.Time
	Inexact     bool
	HIBPStatus  HIBPStatus
	BreachCount int
}

type ScanResult struct {
	Findings      []Finding
	TotalFiles    int
	TotalRules    int
	TotalFindings int
	HIBPChecked   int
	HIBPBreached  int
	HIBPFailed    int
	Duration      time.Duration
	Warnings      []string
}
