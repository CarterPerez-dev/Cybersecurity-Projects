/*
©AngelaMos | 2026
params.go

The parameters that an experiment declares, and their values in one run

The CLI makes its flags from the same list that Bind checks the values against.
An empty value counts as given, because a probe without a credential is asked
for that way. Params notes every name that is read, so Build can refuse a
builder that reads one it did not declare and would only get an empty string.

Key exports:
  Param, Params - A parameter, and the values of a run, which Get() returns
  Bind - Fills in the defaults, and refuses undeclared or missing parameters

Connects to:
  catalog.go - Build() calls Bind() and strayReads(), and sets timing
  experiment.go (cli) - makes a flag out of each Param
  idptier.go, network.go, dnstier.go and others - declare and read parameters
*/

package experiment

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	ParamTarget       = "target"
	ParamURL          = "url"
	ParamToken        = "token"
	ParamInvalidToken = "invalid-token"

	errUndeclared  = "%w: --%s (this experiment accepts: %s)"
	errNoParams    = "%w: --%s (this experiment takes no parameters)"
	errMissing     = "this experiment needs --%s, %s"
	errNotDuration = "--%s was given as %q, which is not a duration; write it like 2s, 500ms or 1m30s"
	errNotCount    = "--%s was given as %q, which is not a whole number"
	errNotPositive = "--%s was given as %q, and a fault with no magnitude is indistinguishable from no fault at all"
	errBelowFloor  = "--%s was given as %s, and khaos needs at least %s: %s"
)

var ErrUndeclaredParam = errors.New(
	"that is not a parameter of this experiment",
)

type Param struct {
	Name     string
	Usage    string
	Required bool
	Default  string
}

type Params struct {
	values map[string]string
	read   map[string]bool
	stray  map[string]bool

	timing Timing
}

func Bind(declared []Param, supplied map[string]string) (*Params, error) {
	names := make([]string, 0, len(declared))
	for _, param := range declared {
		names = append(names, param.Name)
	}

	for _, name := range sorted(supplied) {
		if slices.Contains(names, name) {
			continue
		}
		if len(names) == 0 {
			return nil, fmt.Errorf(errNoParams, ErrUndeclaredParam, name)
		}
		return nil, fmt.Errorf(
			errUndeclared,
			ErrUndeclaredParam,
			name,
			strings.Join(names, nameSep),
		)
	}

	bound := &Params{
		values: make(map[string]string, len(declared)),
		read:   map[string]bool{},
		stray:  map[string]bool{},
	}

	for _, param := range declared {
		value, given := supplied[param.Name]
		if !given {
			value = param.Default
		}
		if value == "" && param.Required {
			return nil, fmt.Errorf(errMissing, param.Name, param.Usage)
		}
		bound.values[param.Name] = value
	}

	return bound, nil
}

func (p *Params) Get(name string) string {
	value, declared := p.values[name]
	if !declared {
		p.stray[name] = true
		return ""
	}

	p.read[name] = true

	return value
}

func (p *Params) strayReads() []string {
	return sorted(p.stray)
}

func (p *Params) unread() []string {
	out := []string{}
	for name := range p.values {
		if !p.read[name] {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func sorted[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for key := range m {
		out = append(out, key)
	}
	slices.Sort(out)
	return out
}

func (p *Params) Duration(name string) (time.Duration, error) {
	raw := p.Get(name)

	value, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf(errNotDuration, name, raw)
	}

	if value <= 0 {
		return 0, fmt.Errorf(errNotPositive, name, raw)
	}

	return value, nil
}

func (p *Params) AtLeast(
	name string,
	floor time.Duration,
	because string,
) (time.Duration, error) {
	value, err := p.Duration(name)
	if err != nil {
		return 0, err
	}

	if value < floor {
		return 0, fmt.Errorf(errBelowFloor, name, value, floor, because)
	}

	return value, nil
}

func (p *Params) Count(name string) (int, error) {
	raw := p.Get(name)

	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf(errNotCount, name, raw)
	}

	if value <= 0 {
		return 0, fmt.Errorf(errNotPositive, name, raw)
	}

	return value, nil
}
