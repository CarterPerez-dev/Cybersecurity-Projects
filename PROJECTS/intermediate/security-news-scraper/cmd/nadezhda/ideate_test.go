/*
©AngelaMos | 2026
ideate_test.go

Tests for AI notes: when a provider is asked, and which story gets the answer

newModel starts a server that answers like a local model and remembers every
request.

Tests:
  A second run skips stories that have a note, and --force asks again
  A note stays with its story, also when a scrape runs while the model thinks
  --model replaces the configured model
  AI that is turned off in the config file stays off, and nothing is sent
  The TUI shows the latest note of a story
  Without a provider and a terminal, ideate stops with an error

Connects to:
  ideate.go, tui.go - the code under test
  harness_test.go - has the lab
  scrape_test.go - uses newModel as well
*/

package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CarterPerez-dev/nadezhda/internal/ai"
	"github.com/CarterPerez-dev/nadezhda/internal/setup"
	"github.com/CarterPerez-dev/nadezhda/internal/store"
	"github.com/CarterPerez-dev/nadezhda/internal/tui"
)

type model struct {
	url           string
	whileThinking func()
	requests      []modelRequest
}

type modelRequest struct {
	Model    string `json:"model"`
	Messages []struct {
		Content string `json:"content"`
	} `json:"messages"`
}

func (r modelRequest) mentions(text string) bool {
	return strings.Contains(r.Messages[len(r.Messages)-1].Content, text)
}

func newModel(t *testing.T, summary string) *model {
	t.Helper()
	m := &model{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req modelRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("model request: %v", err)
		}
		m.requests = append(m.requests, req)
		if m.whileThinking != nil {
			m.whileThinking()
		}
		note, _ := json.Marshal(map[string]any{
			"summary": summary, "why": "widely exploited",
			"angles": []string{"hook one", "hook two", "hook three"}, "format": "newsletter",
		})
		body, _ := json.Marshal(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"content": string(note)}}},
		})
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	m.url = srv.URL
	return m
}

func (m *model) asQwen() string {
	return "ai:\n  enabled: true\n  provider: qwen\n  qwen:\n    base_url: " + m.url + "\n"
}

func TestIdeateCommandEndToEnd(t *testing.T) {
	l := newLab(t, "krebs")
	set(t, &scrapeNoEnrich, true)
	m := newModel(t, "a critical rce")
	l.configure(m.asQwen())
	l.publish("krebs", story{"Critical RCE exploited in the wild", "https://krebs.example/1", "", hoursAgo(1)})
	l.mustRun(runScrape)

	out := l.mustRun(runIdeate)
	for _, want := range []string{"ideated 1", "a critical rce", "hook one", "newsletter"} {
		if !strings.Contains(out, want) {
			t.Errorf("ideate output missing %q\n---\n%s", want, out)
		}
	}

	if out := l.mustRun(runIdeate); !strings.Contains(out, "ideated 0, skipped 1") || len(m.requests) != 1 {
		t.Errorf("second run should skip existing note:\n%s", out)
	}

	set(t, &ideateForce, true)
	if out := l.mustRun(runIdeate); !strings.Contains(out, "ideated 1") {
		t.Errorf("--force should regenerate, not skip:\n%s", out)
	}
}

func TestNotesOutliveAScrape(t *testing.T) {
	l := newLab(t, "alpha", "bravo", "charlie")
	set(t, &scrapeNoEnrich, true)
	m := newModel(t, "a paid summary")
	l.configure(m.asQwen())
	report := func(outlet string) {
		l.publish(outlet, story{"Acme breach exposes millions", "https://" + outlet + ".example/1", "", hoursAgo(1)})
	}
	report("alpha")
	l.mustRun(runScrape)
	l.passHours(48)
	report("bravo")
	l.mustRun(runScrape)
	l.mustRun(runIdeate)

	for _, step := range []struct {
		name   string
		change func()
	}{
		{"nothing changed", func() {}},
		{"another outlet picked the story up", func() { report("charlie") }},
		{"its first article left the clustering window", func() { l.passHours(130) }},
	} {
		step.change()
		l.mustRun(runScrape)
		if out := l.mustRun(runIdeate); len(m.requests) != 1 {
			t.Fatalf("%s: the model was asked %d times about one story\n%s", step.name, len(m.requests), out)
		}
	}
}

func TestNoteIsFiledUnderItsStoryWhenAScrapeRunsMeanwhile(t *testing.T) {
	l := newLab(t, "alpha")
	set(t, &scrapeNoEnrich, true)
	routers := story{"Router vendor breached", "https://alpha.example/1", "", hoursAgo(2)}
	bank := story{"Bank leaks customer records", "https://alpha.example/2", "", hoursAgo(5)}
	l.publish("alpha", routers)
	m := newModel(t, "about routers")
	l.configure(m.asQwen())
	l.mustRun(runScrape)

	m.whileThinking = func() {
		l.publish("alpha", routers, bank)
		if out, err := l.run(runScrape); err != nil {
			t.Errorf("scrape: %v\n%s", err, out)
		}
	}
	l.mustRun(runIdeate)

	m.whileThinking = nil
	l.mustRun(runIdeate)
	if len(m.requests) != 2 || !m.requests[1].mentions("Bank leaks") {
		t.Errorf("the second run must ask about the story without a note, it asked %+v", m.requests[1:])
	}
}

func TestIdeateModelFlagReplacesTheConfiguredModel(t *testing.T) {
	l := newLab(t, "alpha")
	set(t, &scrapeNoEnrich, true)
	m := newModel(t, "s")
	l.configure(m.asQwen())
	l.publish("alpha", story{"Router vendor breached", "https://alpha.example/1", "", hoursAgo(2)})
	l.mustRun(runScrape)
	set(t, &ideateModel, "qwen3:14b")
	l.mustRun(runIdeate)
	if got := m.requests[0].Model; got != "qwen3:14b" {
		t.Errorf("the provider was asked for model %q", got)
	}
}

func TestIdeateStaysOffWhenTheConfigFileSaysSo(t *testing.T) {
	l := newLab(t, "alpha")
	m := newModel(t, "s")
	if err := setup.Save(map[string]string{setup.EnvProvider: "qwen", setup.EnvQwenURL: m.url}); err != nil {
		t.Fatal(err)
	}
	l.configure("ai:\n  enabled: false\n")
	if _, err := l.run(runIdeate); !errors.Is(err, errAIOff) {
		t.Errorf("err = %v, want %v", err, errAIOff)
	}
	if len(m.requests) != 0 {
		t.Error("headlines were sent although the config file turned AI off")
	}
}

func TestTUIShowsTheNewestNoteOfAStory(t *testing.T) {
	l := newLab(t, "alpha")
	set(t, &scrapeNoEnrich, true)
	l.publish("alpha", story{"Router vendor breached", "https://alpha.example/1", "", hoursAgo(2)})
	l.configure(newModel(t, "first note").asQwen())
	l.mustRun(runScrape)
	l.mustRun(runIdeate)
	l.configure(newModel(t, "second note").asQwen())
	set(t, &ideateForce, true)
	l.mustRun(runIdeate)
	l.mustRun(runScrape)

	data := l.storiesInTUI(l.openStore())
	note := data.Notes[data.Scored[0].Cluster.ClusterID]
	if note.Summary != "second note" || len(note.Angles) != 3 || data.StorePath != l.dbPath {
		t.Errorf("note = %+v, store path = %q", note, data.StorePath)
	}
}

func (l *lab) openStore() *store.Store {
	l.t.Helper()
	st, err := store.Open(l.dbPath)
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = st.Close() })
	return st
}

func (l *lab) storiesInTUI(st *store.Store) tui.Data {
	l.t.Helper()
	data, err := loadStories(st, effectiveConfig(l.t), 0, time.Now())
	if err != nil {
		l.t.Fatal(err)
	}
	return data
}

func TestTUIKeepsANoteWithTheStoryItWasMadeFor(t *testing.T) {
	l := newLab(t, "alpha")
	set(t, &scrapeNoEnrich, true)
	routers := story{"Router vendor breached", "https://alpha.example/1", "", hoursAgo(2)}
	bank := story{"Bank leaks customer records", "https://alpha.example/2", "", hoursAgo(5)}
	l.publish("alpha", routers)
	l.mustRun(runScrape)
	st := l.openStore()
	onScreen := l.storiesInTUI(st).Scored[0].Cluster

	l.publish("alpha", routers, bank)
	l.mustRun(runScrape)

	noModel := errors.New("no such model")
	if _, err := storyIdeator(t.Context(), st, &ai.MockProvider{Err: noModel})(onScreen); !errors.Is(err, noModel) {
		t.Errorf("err = %v, want %v", err, noModel)
	}
	if notes := l.storiesInTUI(st).Notes; len(notes) != 0 {
		t.Errorf("notes = %+v although the model gave no answer", notes)
	}

	answer := ai.IdeationResult{Summary: "about routers", Why: "why", Angles: []string{"hook"}, Format: ai.FormatVideo}
	shown, err := storyIdeator(t.Context(), st, &ai.MockProvider{Result: answer})(onScreen)
	if err != nil || shown.Summary != answer.Summary {
		t.Errorf("shown = %+v, %v; want %+v", shown, err, answer)
	}
	data := l.storiesInTUI(st)
	for _, s := range data.Scored {
		title, note := s.Cluster.Articles[0].Title, data.Notes[s.Cluster.ClusterID]
		if wanted := title == routers.title; wanted != reflect.DeepEqual(note, answer) || len(data.Notes) != 1 {
			t.Errorf("%q has the note %+v", title, note)
		}
	}
}

func TestIdeateDisabledErrors(t *testing.T) {
	l := newLab(t, "alpha")
	_, err := l.run(runIdeate)
	if err == nil || !strings.Contains(err.Error(), "not set up") {
		t.Fatalf("expected a 'not set up' error, got %v", err)
	}
}
