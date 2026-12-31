/*
©AngelaMos | 2026
record.go

The shape of run.json, and how the result of a run gets into it

JUnit, the metrics and the JSON on stdout are all made from this record. Of()
copies the fields one by one, so anything new in a Result or a Verdict has to be
added here before a file can have it, and so has a new window, in Phases(). One
that was never measured is left out, because zeros would look like a result.
Version goes up when the shape changes, and Read() takes the older ones too.

Key exports:
  Record, Of - Everything in run.json, and the function that fills it
  Phase, Phases - The windows of a run, and what the files call them
  Version, RecordFile, EventsFile - The version of the shape, and the two files

Connects to:
  verdict.go, experiment.go (experiment) - have the Observation and the Result
  sample.go - counts the outcomes of a window
  write.go, read.go, junit.go, metrics.go - save, read and convert a record
  emit.go - calls Of() at the end of a run
*/

package record

import (
	"time"

	"github.com/CarterPerez-dev/khaos/internal/experiment"
	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const (
	Version = 2

	RecordFile = "run.json"
	EventsFile = "events.jsonl"

	timeLayout = time.RFC3339Nano
)

type Record struct {
	Schema  int    `json:"schema_version"`
	Khaos   string `json:"khaos_version"`
	RunID   string `json:"run_id"`
	Started string `json:"started_at"`
	Ended   string `json:"ended_at"`

	DurationMS int64 `json:"duration_ms"`

	Experiment    Experiment               `json:"experiment"`
	Fault         Fault                    `json:"fault"`
	Configuration experiment.Configuration `json:"configuration"`
	HaltReason    string                   `json:"halt_reason,omitempty"`

	Windows map[string]Window `json:"windows"`

	Verdict Verdict `json:"verdict"`

	Exit           Exit     `json:"exit"`
	ArtifactErrors []string `json:"artifact_errors,omitempty"`

	Events *Events `json:"events,omitempty"`
}

type Experiment struct {
	Name       string `json:"name"`
	Family     string `json:"family"`
	Hypothesis string `json:"hypothesis"`

	Defects   []string `json:"declared_defects"`
	Rationale string   `json:"polarity_rationale,omitempty"`
}

type Fault struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`

	Confirmed bool   `json:"confirmed"`
	Method    string `json:"confirm_method,omitempty"`

	HeldFor int64 `json:"held_for_ms,omitempty"`

	RollbackFailed bool `json:"rollback_failed"`
}

type Window struct {
	Paired   int               `json:"paired"`
	Requests int               `json:"requests"`
	Streams  map[string]Stream `json:"streams"`
}

type Stream struct {
	Countable    int            `json:"countable"`
	Answered     int            `json:"answered"`
	Distribution map[string]int `json:"distribution"`
}

type Verdict struct {
	Epistemic  string   `json:"epistemic"`
	Direction  string   `json:"direction"`
	Cause      string   `json:"cause"`
	Recovery   string   `json:"recovery"`
	Conclusive bool     `json:"conclusive"`
	Defect     bool     `json:"defect"`
	Reasons    []string `json:"reasons"`
	Warnings   []string `json:"warnings,omitempty"`
}

type Exit struct {
	Code    int    `json:"code"`
	Outcome string `json:"outcome,omitempty"`
}

type Events struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	Count  int    `json:"count"`
}

func Of(
	version string,
	result experiment.Result,
	definition experiment.Definition,
	code int,
	outcome string,
) Record {
	ended := result.StartedAt.Add(result.Duration)

	return Record{
		Schema:        Version,
		Khaos:         version,
		RunID:         result.RunID,
		Started:       result.StartedAt.UTC().Format(time.RFC3339Nano),
		Ended:         ended.UTC().Format(time.RFC3339Nano),
		DurationMS:    result.Duration.Milliseconds(),
		Configuration: result.Configuration,
		HaltReason:    result.Observation.HaltReason,
		Experiment: Experiment{
			Name:       result.Experiment,
			Family:     result.Family,
			Hypothesis: result.Hypothesis,
			Defects:    directions(definition.Polarity.Defects),
			Rationale:  definition.Polarity.Rationale,
		},
		Fault: Fault{
			Kind:           result.Fault.Kind,
			Target:         result.Fault.Target,
			Confirmed:      result.Observation.FaultConfirmed,
			Method:         result.Observation.ConfirmMethod,
			HeldFor:        result.Observation.FaultFor.Milliseconds(),
			RollbackFailed: result.Observation.RollbackFailed,
		},
		Windows: windows(result.Observation),
		Verdict: Verdict{
			Epistemic:  string(result.Verdict.Epistemic),
			Direction:  string(result.Verdict.Direction),
			Cause:      string(result.Verdict.Cause),
			Recovery:   string(result.Verdict.Recovery),
			Conclusive: result.Verdict.Conclusive,
			Defect:     result.Verdict.Defect,
			Reasons:    result.Verdict.Reasons,
			Warnings:   warnings(result.Verdict.Warnings),
		},
		Exit: Exit{Code: code, Outcome: outcome},
	}
}

func directions(from []experiment.Direction) []string {
	out := make([]string, 0, len(from))
	for _, direction := range from {
		out = append(out, string(direction))
	}
	return out
}

func warnings(from []experiment.Warning) []string {
	out := make([]string, 0, len(from))
	for _, warning := range from {
		out = append(out, string(warning))
	}
	return out
}

type Phase struct {
	Name   string
	Window probe.Window
}

func Phases(observation experiment.Observation) []Phase {
	return []Phase{
		{"baseline", observation.Baseline},
		{"fault", observation.Fault},
		{"shift", observation.Shift},
		{"resumed", observation.Resumed},
		{"recovery", observation.Recovery},
	}
}

func windows(observation experiment.Observation) map[string]Window {
	out := map[string]Window{}

	for _, phase := range Phases(observation) {
		if phase.Window.Valid.Len()+phase.Window.Invalid.Len()+
			phase.Window.Revoked.Len()+phase.Window.Forged.Len() == 0 {
			continue
		}

		out[phase.Name] = aggregate(phase.Window)
	}

	return out
}

func aggregate(window probe.Window) Window {
	out := Window{
		Paired:   window.Paired(),
		Requests: window.Requests(),
		Streams:  map[string]Stream{},
	}

	for name, stream := range map[string]probe.Stream{
		"valid":   window.Valid,
		"invalid": window.Invalid,
		"revoked": window.Revoked,
		"forged":  window.Forged,
	} {
		if stream.Len() == 0 {
			continue
		}

		out.Streams[name] = Stream{
			Countable:    stream.Countable(),
			Answered:     stream.Answered(),
			Distribution: distribution(stream),
		}
	}

	return out
}

func distribution(stream probe.Stream) map[string]int {
	out := map[string]int{}
	for disposition, count := range stream.Distribution() {
		out[string(disposition)] = count
	}
	return out
}
