/*
©AngelaMos | 2026
config.go

Scan configuration struct and target-selection helpers

Config holds all CLI options passed to docksec and exposes methods
for interpreting them. Scan targets (containers, daemon, images,
files) are resolved here so the rest of the pipeline doesn't parse
strings. Severity filtering, container name filtering, and fail-on
threshold logic lives here as well.

Without a target, a scan covers the whole host, or only the files when
there are any. A value that cannot be interpreted is an error. Ignoring
it would switch off the option it was meant for, and a misspelled
fail-on severity would let every build pass. Upper case is no mistake,
neither in a target nor in a severity.

docker ps prints the container web, docker inspect prints it as /web. A
pattern means the same container in either form.

Key exports:
  Config - scan options including targets, severity filters, and output
  New - creates Config with sensible defaults
  Config.Validate - rejects unknown targets and severities, malformed
container name patterns, include patterns for containers nobody looks at,
and a scan without workers
  Config.NeedsDocker - false when only files are scanned
  Config.MissingContainers - include patterns that match no container

Connects to:
  finding.go - resolves severity strings to Severity values
  constants.go - reads the worker counts and the target names
  main.go - fields populated from cobra flags
  scanner.go - passed to Scanner on construction
  analyzer/container.go - filters containers by name
*/

package config

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/CarterPerez-dev/docksec/internal/finding"
)

var (
	targetNames = []string{
		TargetAll, TargetContainers, TargetDaemon, TargetImages,
	}
	errEmptyPattern = errors.New("it has no name in it")
	errNoContainers = errors.New(
		"--include-container has no effect, because this scan does not " +
			"look at containers: add --target containers",
	)
)

type Config struct {
	Targets           []string
	Files             []string
	Output            string
	OutputFile        string
	Severity          []string
	CISControls       []string
	ExcludeContainers []string
	IncludeContainers []string
	FailOn            string
	Quiet             bool
	Verbose           bool
	Workers           int
	Version           string
}

func New() *Config {
	return &Config{
		Output:  "terminal",
		Workers: DefaultWorkerCount,
	}
}

func (c *Config) Validate() error {
	if c.Workers < 1 {
		return fmt.Errorf(
			"--workers %d: choose a number from 1 to %d",
			c.Workers,
			MaxWorkers,
		)
	}
	for _, target := range c.Targets {
		if !slices.Contains(targetNames, normalize(target)) {
			return unknownValue("--target", target, targetNames)
		}
	}
	for _, severity := range c.Severity {
		if _, ok := finding.ParseSeverity(severity); !ok {
			return unknownValue(
				"--severity",
				severity,
				finding.SeverityNames(),
			)
		}
	}
	if _, ok := c.GetFailOnSeverity(); c.FailOn != "" && !ok {
		return unknownValue("--fail-on", c.FailOn, finding.SeverityNames())
	}
	for _, pattern := range slices.Concat(
		c.IncludeContainers,
		c.ExcludeContainers,
	) {
		_, err := path.Match(pattern, "")
		if strings.TrimPrefix(pattern, "/") == "" {
			err = errEmptyPattern
		}
		if err != nil {
			return fmt.Errorf("container name pattern %q: %w", pattern, err)
		}
	}
	if len(c.IncludeContainers) > 0 && !c.ShouldScanContainers() {
		return errNoContainers
	}
	return nil
}

func unknownValue(flag, value string, choices []string) error {
	return fmt.Errorf(
		"unknown value %q for %s: choose from %s",
		value,
		flag,
		strings.Join(choices, ", "),
	)
}

func (c *Config) NeedsDocker() bool {
	return len(c.Targets) > 0 || len(c.Files) == 0
}

func (c *Config) ShouldScanContainers() bool {
	return c.includesTarget(TargetContainers)
}

func (c *Config) IncludesContainer(names []string) bool {
	return len(c.IncludeContainers) == 0 ||
		matchesAny(c.IncludeContainers, names)
}

func (c *Config) ExcludesContainer(names []string) bool {
	return matchesAny(c.ExcludeContainers, names)
}

func (c *Config) MissingContainers(names []string) []string {
	var missing []string
	for _, pattern := range c.IncludeContainers {
		if !matchesAny([]string{pattern}, names) {
			missing = append(missing, pattern)
		}
	}
	return missing
}

func matchesAny(patterns, names []string) bool {
	return slices.ContainsFunc(patterns, func(pattern string) bool {
		pattern = strings.TrimPrefix(pattern, "/")
		return slices.ContainsFunc(names, func(name string) bool {
			matched, _ := path.Match(pattern, strings.TrimPrefix(name, "/"))
			return matched
		})
	})
}

func (c *Config) ShouldScanDaemon() bool {
	return c.includesTarget(TargetDaemon)
}

func (c *Config) ShouldScanImages() bool {
	return c.includesTarget(TargetImages)
}

func (c *Config) includesTarget(target string) bool {
	return c.NeedsDocker() && (len(c.Targets) == 0 ||
		slices.ContainsFunc(c.Targets, func(requested string) bool {
			requested = normalize(requested)
			return requested == TargetAll || requested == target
		}))
}

func normalize(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func (c *Config) GetFailOnSeverity() (finding.Severity, bool) {
	if c.FailOn == "" {
		return finding.SeverityInfo, false
	}
	sev, ok := finding.ParseSeverity(c.FailOn)
	return sev, ok
}

func (c *Config) GetSeverityFilters() []finding.Severity {
	if len(c.Severity) == 0 {
		return nil
	}
	var severities []finding.Severity
	for _, s := range c.Severity {
		if sev, ok := finding.ParseSeverity(s); ok {
			severities = append(severities, sev)
		}
	}
	return severities
}

func (c *Config) ShouldIncludeSeverity(sev finding.Severity) bool {
	filters := c.GetSeverityFilters()
	if len(filters) == 0 {
		return true
	}
	for _, f := range filters {
		if f == sev {
			return true
		}
	}
	return false
}
