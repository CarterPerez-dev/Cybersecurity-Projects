/*
©AngelaMos | 2026
configuration.go

The settings of a run in the form that is saved, so that khaos can repeat it

A credential is saved as the name of its environment variable, and so is a URL
that may contain one. What the range answered is marked with FromRange. Resolve
leaves it out, so that the running range has to answer it again.

Key exports:
  Configuration - All settings, and Resolve() turns them back into parameters
  ParameterValue - Where a parameter comes from: a value, a variable, the range
  Identity, Schedule - The target that a replay compares, and the timing as text

Connects to:
  catalog.go - Build() calls configuration()
  configuration.go (cli) - reads it from a file, and adds target and versions
  record.go - puts it into run.json
*/

package experiment

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

type ParameterValue struct {
	Value string `json:"value,omitempty" yaml:"value,omitempty"`
	Env   string `json:"env,omitempty"   yaml:"env,omitempty"`
	Range bool   `json:"range,omitempty" yaml:"range,omitempty"`
}

type Configuration struct {
	Schema     int                       `json:"schema_version"        yaml:"schema_version"`
	Experiment string                    `json:"experiment"            yaml:"experiment"`
	Project    string                    `json:"project,omitempty"     yaml:"project,omitempty"`
	Parameters map[string]ParameterValue `json:"parameters"            yaml:"parameters"`
	Timing     Schedule                  `json:"timing"                yaml:"timing"`
	AbortAfter int                       `json:"abort_after,omitempty" yaml:"abort_after,omitempty"`
	Target     Identity                  `json:"target"                yaml:"target"`
	Versions   map[string]string         `json:"versions,omitempty"    yaml:"versions,omitempty"`
}

type Identity struct {
	ID      string `json:"id,omitempty"       yaml:"id,omitempty"`
	Image   string `json:"image,omitempty"    yaml:"image,omitempty"`
	ImageID string `json:"image_id,omitempty" yaml:"image_id,omitempty"`
	Daemon  string `json:"daemon,omitempty"   yaml:"daemon,omitempty"`
}

type Schedule struct {
	Sample   string `json:"sample_every" yaml:"sample_every"`
	Baseline string `json:"baseline_for" yaml:"baseline_for"`
	Fault    string `json:"fault_for"    yaml:"fault_for"`
	Recovery string `json:"recover_for"  yaml:"recover_for"`
}

func configuration(
	definition Definition,
	p *Params,
	timing Timing,
) Configuration {
	t := timing.withDefaults()
	config := Configuration{
		Schema: 1, Experiment: definition.Name,
		Parameters: make(map[string]ParameterValue, len(definition.Params)),
		Timing: Schedule{
			Sample: t.SampleInterval.String(), Baseline: t.BaselineFor.String(),
			Fault: t.FaultFor.String(), Recovery: t.RecoveryFor.String(),
		},
	}
	for _, param := range definition.Params {
		source := ParameterValue{Value: p.values[param.Name]}
		if source.Value != param.Default &&
			sensitiveParameter(param.Name, source.Value) {
			source = ParameterValue{Env: "KHAOS_" + strings.ToUpper(
				strings.ReplaceAll(param.Name, "-", "_"),
			)}
		}
		config.Parameters[param.Name] = source
	}
	return config
}

func (c Configuration) FromRange(name string) {
	c.Parameters[name] = ParameterValue{
		Value: c.Parameters[name].Value, Range: true,
	}
}

func sensitiveParameter(name, value string) bool {
	if value == "" {
		return false
	}
	if strings.Contains(name, "token") || name == ParamClientSecret {
		return true
	}
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme != "" &&
		(parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "")
}

func (c Configuration) Resolve(
	lookup func(string) (string, bool),
) (map[string]string, Timing, error) {
	if c.Schema != 1 || c.AbortAfter < 0 {
		return nil, Timing{}, fmt.Errorf(
			"unsupported configuration schema %d or negative abort_after",
			c.Schema,
		)
	}
	params := make(map[string]string, len(c.Parameters))
	for name, source := range c.Parameters {
		switch {
		case source.Env != "" && (source.Value != "" || source.Range):
			return nil, Timing{}, fmt.Errorf(
				"parameter %s has env, so it cannot have value or range too",
				name,
			)
		case source.Env != "":
			value, found := lookup(source.Env)
			if !found {
				return nil, Timing{}, fmt.Errorf(
					"parameter %s needs environment variable %s",
					name, source.Env,
				)
			}
			params[name] = value
		case !source.Range:
			params[name] = source.Value
		}
	}
	timing, err := c.Timing.Resolve()
	return params, timing, err
}

func (s Schedule) Resolve() (Timing, error) {
	timing := Timing{}
	for _, field := range []struct {
		name string
		raw  string
		into *time.Duration
	}{
		{"sample_every", s.Sample, &timing.SampleInterval},
		{"baseline_for", s.Baseline, &timing.BaselineFor},
		{"fault_for", s.Fault, &timing.FaultFor},
		{"recover_for", s.Recovery, &timing.RecoveryFor},
	} {
		if field.raw == "" {
			continue
		}
		value, err := time.ParseDuration(field.raw)
		if err != nil || value <= 0 {
			return Timing{}, fmt.Errorf(
				"timing.%s must be a positive duration", field.name,
			)
		}
		*field.into = value
	}
	return timing.withDefaults(), nil
}
