/*
©AngelaMos | 2026
source.go

Reads and checks the list of news feeds, the built-in one or the user's own

sources.yaml is compiled into the binary, and a file named in sources_path
replaces it. An unknown key is an error, so a typo in enabled cannot switch a
feed off unnoticed. Names are unique, because the store tells feeds apart by
them. The type is checked and stored, but gofeed detects the format by itself.

Key exports:
  Load, Defaults - The list in a file, and the built-in one
  Source, Enabled - One feed, and the filter for those that are switched on

Connects to:
  scrape.go, sources.go, watch.go (cmd) - call Load and Enabled
  pipeline.go, ingest.go - get the feeds to read as a list of Source
  sources.yaml - the built-in list
*/

package source

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"

	"gopkg.in/yaml.v3"
)

//go:embed sources.yaml
var embedded []byte

type Kind string

const (
	KindRSS  Kind = "rss"
	KindAtom Kind = "atom"
)

type Source struct {
	Name    string   `yaml:"name"`
	Title   string   `yaml:"title"`
	URL     string   `yaml:"url"`
	Type    Kind     `yaml:"type"`
	Weight  float64  `yaml:"weight"`
	Tags    []string `yaml:"tags"`
	Enabled bool     `yaml:"enabled"`
}

func Defaults() ([]Source, error) {
	return parse(embedded)
}

func Load(path string) ([]Source, error) {
	if path == "" {
		return Defaults()
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read sources: %w", err)
	}
	return parse(raw)
}

func parse(raw []byte) ([]Source, error) {
	var out []Source
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&out); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse sources: %w", err)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("sources: no entries")
	}
	seen := make(map[string]struct{}, len(out))
	for i, s := range out {
		if s.Name == "" {
			return nil, fmt.Errorf("sources[%d]: name is required", i)
		}
		if _, dup := seen[s.Name]; dup {
			return nil, fmt.Errorf("sources: duplicate name %q", s.Name)
		}
		seen[s.Name] = struct{}{}
		if _, err := url.ParseRequestURI(s.URL); err != nil {
			return nil, fmt.Errorf("sources[%s]: invalid url %q: %w", s.Name, s.URL, err)
		}
		switch s.Type {
		case KindRSS, KindAtom:
		default:
			return nil, fmt.Errorf("sources[%s]: type must be rss or atom, got %q", s.Name, s.Type)
		}
	}
	return out, nil
}

func Enabled(all []Source) []Source {
	out := make([]Source, 0, len(all))
	for _, s := range all {
		if s.Enabled {
			out = append(out, s)
		}
	}
	return out
}
