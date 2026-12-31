/*
©AngelaMos | 2026
emit.go

Writes the results of a run: the record, JUnit XML, metrics, JSON on stdout

JUnit and the metrics are made from the record, so all of them say the same.
If a file cannot be written, a run that would end with 0 ends with 1, and any
other keeps its code. The files are then written again with the final code.

Key exports:
  Projections - the paths of the JUnit file and the metrics file
  ExitCode - the exit status for an error, and also the code in the record

Connects to:
  experiment.go - calls emitRecord() at the end of a run, has the Output type
  main.go (khaos) - calls ExitCode() when a command fails
  write.go, junit.go, metrics.go - build and write the files
  exit.go - has the codes and the Exit type
*/

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/khaos/internal/experiment"
	"github.com/CarterPerez-dev/khaos/internal/record"
	"github.com/CarterPerez-dev/khaos/internal/run"
	"github.com/CarterPerez-dev/khaos/internal/version"
)

const (
	errUnknownOutput = "%w: %q (khaos writes %s or %s)"
	errRecordWrite   = "%w: %v"
	warnRecordWrite  = "khaos could not write the run record: %v\n"
)

var ErrUnknownOutput = errors.New(
	"that is not an output shape khaos can write",
)

var ErrRecordUnwritten = errors.New(
	"the run finished and khaos could not write the record you asked for",
)

func outputShape(cmd *cobra.Command) (string, error) {
	shape, err := cmd.Flags().GetString(flagOutput)
	if err != nil {
		return "", err
	}

	switch shape {
	case outputText, outputJSON:
		return shape, nil
	default:
		return "", fmt.Errorf(
			errUnknownOutput,
			ErrUnknownOutput,
			shape,
			outputText,
			outputJSON,
		)
	}
}

type Projections struct {
	JUnit   string
	Metrics string
}

func projectionsOf(cmd *cobra.Command) (Projections, error) {
	junit, err := cmd.Flags().GetString(flagJUnit)
	if err != nil {
		return Projections{}, err
	}

	metrics, err := cmd.Flags().GetString(flagMetricsOut)
	if err != nil {
		return Projections{}, err
	}

	return Projections{JUnit: junit, Metrics: metrics}, nil
}

func emitRecord(
	out io.Writer,
	definition experiment.Definition,
	result experiment.Result,
	outcome error,
	emit Output,
) error {
	code, name := exitDetail(outcome)

	rec := record.Of(version.Version(), result, definition, code, name)

	var writeErr error

	if emit.Record != "" {
		rec, writeErr = record.Write(
			emit.Record,
			rec,
			record.EventsOf(result.Observation),
		)
	}

	if err := writeProjections(rec, emit.Projections); err != nil {
		writeErr = errors.Join(writeErr, err)
	}

	if writeErr != nil {
		outcome = publicationFailure(&rec, outcome, writeErr)
		writeErr = errors.Join(writeErr, correctArtifacts(rec, emit))
	}

	if emit.Shape == outputJSON {
		body, err := record.Encode(rec)
		if err == nil {
			var written int
			written, err = out.Write(body)
			if err == nil && written != len(body) {
				err = io.ErrShortWrite
			}
		}
		if err != nil {
			outcome = publicationFailure(&rec, outcome, err)
			writeErr = errors.Join(writeErr, err, correctArtifacts(rec, emit))
		}
	}

	if writeErr != nil {
		fmt.Fprintf(emit.diagnostic(), warnRecordWrite, writeErr)
	}
	return outcome
}

func publicationFailure(rec *record.Record, outcome, failure error) error {
	rec.ArtifactErrors = append(rec.ArtifactErrors, failure.Error())
	if outcome == nil {
		outcome = fmt.Errorf(errRecordWrite, ErrRecordUnwritten, failure)
	}
	rec.Exit.Code, rec.Exit.Outcome = exitDetail(outcome)
	return outcome
}

func correctArtifacts(rec record.Record, emit Output) error {
	var err error
	if emit.Record != "" {
		err = record.WriteRecord(emit.Record, rec)
	}
	return errors.Join(err, writeProjections(rec, emit.Projections))
}

func writeProjections(rec record.Record, into Projections) error {
	var failures error

	if into.JUnit != "" {
		body, err := record.JUnit(rec)
		if err != nil {
			failures = errors.Join(failures, err)
		} else {
			failures = errors.Join(
				failures,
				record.WriteFile(into.JUnit, body, record.PrivateMode),
			)
		}
	}

	if into.Metrics != "" {
		failures = errors.Join(
			failures,
			record.WriteFile(
				into.Metrics, record.Metrics(rec), record.MetricsMode,
			),
		)
	}

	return failures
}

func exitDetail(outcome error) (int, string) {
	if outcome == nil {
		return CodeOK, ""
	}

	if errors.Is(outcome, run.ErrRevertFailed) ||
		errors.Is(outcome, ErrNotRecovered) {
		return CodeRollback, string(outcomeRollback)
	}

	var exit *Exit
	if errors.As(outcome, &exit) {
		return exit.Code, string(exit.Outcome)
	}

	if errors.Is(outcome, context.Canceled) {
		return CodeInterrupted, string(OutcomeInterrupted)
	}

	return CodeUsage, ""
}

func ExitCode(outcome error) int {
	code, _ := exitDetail(outcome)

	return code
}
