/*
©AngelaMos | 2026
metrics.go

Turns a record into a metrics file for the textfile collector of node_exporter

The collector reads all files of its folder as one page. So every series has
labels for the experiment, its family and the target, and two files that differ
in one of them never share a series. The run ID and the words of the verdict are
labels of khaos_run_info, which is always 1. A file that breaks a rule of the
format is dropped as a whole.

Connects to:
  record.go - has the record
  emit.go - writes the result to the path in --metrics-out
  projection_test.go - checks the rules of the format
*/

package record

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	metricPrefix = "khaos_"

	helpInfo = "# HELP " + metricPrefix +
		"run_info the run this file describes, as labels on a constant 1\n"
	typeInfo = "# TYPE " + metricPrefix + "run_info gauge\n"

	helpExit = "# HELP " + metricPrefix +
		"run_exit_code the code khaos returned to the shell\n"
	typeExit = "# TYPE " + metricPrefix + "run_exit_code gauge\n"

	helpMetricDefect = "# HELP " + metricPrefix +
		"run_defect 1 when the control failed in the direction this experiment declares a defect\n"
	typeMetricDefect = "# TYPE " + metricPrefix + "run_defect gauge\n"

	helpConclusive = "# HELP " + metricPrefix +
		"run_conclusive 1 when khaos stands behind this verdict as conclusive\n"
	typeConclusive = "# TYPE " + metricPrefix + "run_conclusive gauge\n"

	helpConfirmed = "# HELP " + metricPrefix +
		"run_fault_confirmed 1 when khaos measured the fault actually taking effect\n"
	typeConfirmed = "# TYPE " + metricPrefix + "run_fault_confirmed gauge\n"

	helpDuration = "# HELP " + metricPrefix +
		"run_duration_seconds how long the run took\n"
	typeDuration = "# TYPE " + metricPrefix + "run_duration_seconds gauge\n"

	helpObservations = "# HELP " + metricPrefix +
		"observations the probe observations khaos recorded, by window, stream and disposition\n"
	typeObservations = "# TYPE " + metricPrefix + "observations gauge\n"
)

func Metrics(rec Record) []byte {
	out := &strings.Builder{}

	subject := fmt.Sprintf(
		"experiment=%s,family=%s,target=%s",
		quote(rec.Experiment.Name),
		quote(rec.Experiment.Family),
		quote(rec.Fault.Target),
	)

	out.WriteString(helpInfo)
	out.WriteString(typeInfo)
	fmt.Fprintf(
		out,
		"%srun_info{%s,run_id=%s,version=%s,epistemic=%s,direction=%s,cause=%s,outcome=%s} 1\n",
		metricPrefix,
		subject,
		quote(rec.RunID),
		quote(rec.Khaos),
		quote(rec.Verdict.Epistemic),
		quote(rec.Verdict.Direction),
		quote(rec.Verdict.Cause),
		quote(rec.Exit.Outcome),
	)

	for _, each := range []struct {
		help, typed, name string
		value             float64
	}{
		{helpExit, typeExit, "run_exit_code", float64(rec.Exit.Code)},
		{
			helpMetricDefect, typeMetricDefect, "run_defect",
			flag(rec.Verdict.Defect),
		},
		{
			helpConclusive, typeConclusive, "run_conclusive",
			flag(rec.Verdict.Conclusive),
		},
		{
			helpConfirmed, typeConfirmed, "run_fault_confirmed",
			flag(rec.Fault.Confirmed),
		},
		{
			helpDuration, typeDuration, "run_duration_seconds",
			float64(rec.DurationMS) / 1000,
		},
	} {
		out.WriteString(each.help)
		out.WriteString(each.typed)
		fmt.Fprintf(
			out,
			"%s%s{%s} %s\n",
			metricPrefix, each.name, subject, number(each.value),
		)
	}

	writeObservations(out, rec, subject)

	return []byte(out.String())
}

func writeObservations(out *strings.Builder, rec Record, subject string) {
	type sample struct {
		key   string
		value int
	}

	samples := []sample{}

	for window, w := range rec.Windows {
		for stream, s := range w.Streams {
			for disposition, count := range s.Distribution {
				samples = append(samples, sample{
					key: fmt.Sprintf(
						"{%s,window=%s,stream=%s,disposition=%s}",
						subject,
						quote(window),
						quote(stream),
						quote(disposition),
					),
					value: count,
				})
			}
		}
	}

	if len(samples) == 0 {
		return
	}

	sort.Slice(samples, func(i, j int) bool {
		return samples[i].key < samples[j].key
	})

	out.WriteString(helpObservations)
	out.WriteString(typeObservations)

	for _, each := range samples {
		fmt.Fprintf(
			out,
			"%sobservations%s %d\n",
			metricPrefix,
			each.key,
			each.value,
		)
	}
}

func number(value float64) string {
	switch {
	case value != value:
		return "NaN"
	case value > 1e308:
		return "+Inf"
	case value < -1e308:
		return "-Inf"
	default:
		return strconv.FormatFloat(value, 'f', -1, 64)
	}
}

func flag(set bool) float64 {
	if set {
		return 1
	}
	return 0
}

func quote(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	value = strings.ReplaceAll(value, "\n", `\n`)

	return `"` + value + `"`
}
