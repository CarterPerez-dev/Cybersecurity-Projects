/*
©AngelaMos | 2026
scanner.go

Main scan orchestrator that builds, runs, filters, and reports all
analyzer results

Assembles analyzers from config targets, runs them concurrently in an
errgroup worker pool, merges findings, applies severity and CIS control
filters, calls the reporter, and checks the fail-on threshold for CI
exit codes. ExitError signals to main.go that findings exceeded the
configured threshold.

A worker runs one analyzer: a file, the daemon, all images, or all
containers. An errgroup with a limit of zero never starts anything, so
workerCount turns zero and less into the default.

An analyzer that fails does not stop the others. Its error goes into the
report next to their findings, and Run returns an error, so a scan with
gaps never passes as a clean one.

The two filters differ in reach. A CIS control filter narrows what the
scan is about, so it also narrows what the threshold sees. A severity
filter and MaxTotalFindings only shorten the report.

A file is a compose file if its name says YAML or JSON. Everything else
is read as a Dockerfile, because docker build -f takes any name.

Key exports:
  Scanner - orchestrator with Run() driving the full pipeline
  New - creates Scanner with analyzers, slog logger, reporter, and a
Docker client unless only files are scanned
  ExitError - typed error carrying an exit code for the fail-on feature

Connects to:
  config/config.go - all scan options and filter logic
  config/constants.go - DefaultWorkerCount, MaxWorkers, MaxTotalFindings,
ExitFindings
  docker/client.go - Docker client passed to runtime analyzers
  analyzer/*.go - constructs and runs each Analyzer, collects Results
  report/reporter.go - NewReporter called with the output options
  finding.go - Collection filtered and passed to Reporter
*/

package scanner

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/CarterPerez-dev/docksec/internal/analyzer"
	"github.com/CarterPerez-dev/docksec/internal/config"
	"github.com/CarterPerez-dev/docksec/internal/docker"
	"github.com/CarterPerez-dev/docksec/internal/finding"
	"github.com/CarterPerez-dev/docksec/internal/report"
)

var errIncomplete = errors.New(
	"scan incomplete: some targets could not be scanned",
)

type Scanner struct {
	cfg       *config.Config
	client    *docker.Client
	analyzers []analyzer.Analyzer
	logger    *slog.Logger
	reporter  report.Reporter
}

func New(cfg *config.Config) (*Scanner, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	var client *docker.Client
	if cfg.NeedsDocker() {
		var err error
		client, err = docker.NewClient()
		if err != nil {
			return nil, fmt.Errorf("creating docker client: %w", err)
		}
	}

	analyzers := buildAnalyzers(cfg, client)
	if err := requireChecks(cfg.CISControls, analyzers); err != nil {
		return nil, err
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: getLogLevel(cfg),
	}))

	reporter, err := report.NewReporter(cfg)
	if err != nil {
		return nil, fmt.Errorf("creating reporter: %w", err)
	}

	return &Scanner{
		cfg:       cfg,
		client:    client,
		analyzers: analyzers,
		logger:    logger,
		reporter:  reporter,
	}, nil
}

func (s *Scanner) Close() error {
	if s.client == nil {
		return nil
	}
	return s.client.Close()
}

func (s *Scanner) Run(ctx context.Context) error {
	if s.client != nil {
		if err := s.client.Ping(ctx); err != nil {
			return fmt.Errorf("docker daemon not accessible: %w", err)
		}
	}

	s.logger.Info("starting security scan")

	results := s.runAnalyzers(ctx, s.analyzers)
	if ctx.Err() != nil {
		return fmt.Errorf("scan interrupted: %w", context.Cause(ctx))
	}

	findings, failures := mergeResults(results)
	findings = s.filterByControl(findings)

	err := s.reporter.Report(s.filterBySeverity(findings), failures)
	if err != nil {
		return fmt.Errorf("generating report: %w", err)
	}

	if err := s.checkFailThreshold(findings); err != nil {
		return err
	}
	if len(failures) > 0 {
		return errIncomplete
	}
	return nil
}

func buildAnalyzers(
	cfg *config.Config,
	client *docker.Client,
) []analyzer.Analyzer {
	var analyzers []analyzer.Analyzer

	if cfg.ShouldScanContainers() {
		analyzers = append(
			analyzers,
			analyzer.NewContainerAnalyzer(client, cfg),
		)
	}

	if cfg.ShouldScanDaemon() {
		analyzers = append(analyzers, analyzer.NewDaemonAnalyzer(client))
	}

	if cfg.ShouldScanImages() {
		analyzers = append(analyzers, analyzer.NewImageAnalyzer(client))
	}

	for _, file := range cfg.Files {
		analyzers = append(analyzers, newFileAnalyzer(file))
	}

	return analyzers
}

func newFileAnalyzer(file string) analyzer.Analyzer {
	switch strings.ToLower(filepath.Ext(file)) {
	case ".yml", ".yaml", ".json":
		return analyzer.NewComposeAnalyzer(file)
	default:
		return analyzer.NewDockerfileAnalyzer(file)
	}
}

func requireChecks(controls []string, analyzers []analyzer.Analyzer) error {
	var checked []string
	for _, a := range analyzers {
		for _, control := range a.Controls() {
			if !slices.Contains(checked, control) {
				checked = append(checked, control)
			}
		}
	}

	for _, control := range controls {
		if !slices.Contains(checked, control) {
			return fmt.Errorf(
				"nothing in this scan checks --cis %q: choose from %s",
				control,
				strings.Join(checked, ", "),
			)
		}
	}
	return nil
}

func (s *Scanner) runAnalyzers(
	ctx context.Context,
	analyzers []analyzer.Analyzer,
) []analyzer.Result {
	var g errgroup.Group
	g.SetLimit(workerCount(s.cfg.Workers))

	results := make([]analyzer.Result, len(analyzers))
	for i, a := range analyzers {
		g.Go(func() error {
			results[i] = s.runAnalyzer(ctx, a)
			return nil
		})
	}
	_ = g.Wait()

	return results
}

func workerCount(requested int) int {
	if requested <= 0 {
		return config.DefaultWorkerCount
	}
	return min(requested, config.MaxWorkers)
}

func (s *Scanner) runAnalyzer(
	ctx context.Context,
	a analyzer.Analyzer,
) analyzer.Result {
	s.logger.Debug("running analyzer", "name", a.Name())

	result := analyzer.Result{Analyzer: a.Name()}
	result.Findings, result.Error = a.Analyze(ctx)
	if result.Error != nil {
		s.logger.Warn(
			"analyzer failed",
			"name",
			a.Name(),
			"error",
			result.Error,
		)
	}
	return result
}

func mergeResults(
	results []analyzer.Result,
) (findings finding.Collection, failures []error) {
	for _, result := range results {
		findings = append(findings, result.Findings...)
		for _, err := range splitJoined(result.Error) {
			failures = append(
				failures,
				fmt.Errorf("%s: %w", result.Analyzer, err),
			)
		}
	}
	return findings, failures
}

func splitJoined(err error) []error {
	if err == nil {
		return nil
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		return joined.Unwrap()
	}
	return []error{err}
}

func (s *Scanner) filterByControl(
	findings finding.Collection,
) finding.Collection {
	if len(s.cfg.CISControls) == 0 {
		return findings
	}

	var filtered finding.Collection
	for _, f := range findings {
		if f.CISControl != nil &&
			slices.Contains(s.cfg.CISControls, f.CISControl.ID) {
			filtered = append(filtered, f)
		}
	}
	return filtered
}

func (s *Scanner) filterBySeverity(
	findings finding.Collection,
) finding.Collection {
	var filtered finding.Collection
	for _, f := range findings {
		if s.cfg.ShouldIncludeSeverity(f.Severity) {
			filtered = append(filtered, f)
		}
	}

	if len(filtered) > config.MaxTotalFindings {
		s.logger.Warn(
			"report shortened to the maximum number of findings",
			"limit",
			config.MaxTotalFindings,
			"found",
			len(filtered),
		)
		filtered = filtered[:config.MaxTotalFindings]
	}
	return filtered
}

func (s *Scanner) checkFailThreshold(findings finding.Collection) error {
	threshold, ok := s.cfg.GetFailOnSeverity()
	if !ok {
		return nil
	}

	failing := findings.AtOrAbove(threshold)
	if len(failing) == 0 {
		return nil
	}

	worst := slices.MaxFunc(failing, func(a, b *finding.Finding) int {
		return cmp.Compare(a.Severity, b.Severity)
	})
	return &ExitError{
		Code: config.ExitFindings,
		Message: fmt.Sprintf(
			"findings at or above %s severity: %d, the worst is %s",
			threshold,
			len(failing),
			worst.Severity,
		),
	}
}

type ExitError struct {
	Code    int
	Message string
}

func (e *ExitError) Error() string {
	return e.Message
}

func getLogLevel(cfg *config.Config) slog.Level {
	if cfg.Quiet {
		return slog.LevelError
	}
	if cfg.Verbose {
		return slog.LevelDebug
	}
	return slog.LevelInfo
}
