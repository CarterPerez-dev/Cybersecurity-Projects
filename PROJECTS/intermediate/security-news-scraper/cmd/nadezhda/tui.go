/*
©AngelaMos | 2026
tui.go

The tui command: gives the terminal UI its stories and its AI provider

The UI gets two functions and never opens the database itself. loadStories reads
the ranked stories, the details of their CVEs, and the latest note of each.
storyIdeator asks the provider for ideas about one story and saves the answer.
If AI is turned on and the key of its provider is missing, the UI does not start.

Connects to:
  model.go - Run starts the UI with both functions
  store.go - DigestClusters and GetCVE read the stories
  rank.go - Rank puts them in order
  provider.go - Factory and RequestFromCluster prepare the question
  ideate.go - saveNote stores the answer
*/

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/nadezhda/internal/ai"
	"github.com/CarterPerez-dev/nadezhda/internal/config"
	"github.com/CarterPerez-dev/nadezhda/internal/rank"
	"github.com/CarterPerez-dev/nadezhda/internal/store"
	"github.com/CarterPerez-dev/nadezhda/internal/tui"
)

var tuiSince string

var tuiCmd = &cobra.Command{
	Use:   "tui",
	Short: "Browse aggregated news in an interactive terminal UI",
	RunE:  runTUI,
}

func init() {
	tuiCmd.Flags().StringVar(&tuiSince, "since", "", "only clusters active within this window (e.g. 24h, 168h)")
	rootCmd.AddCommand(tuiCmd)
}

func runTUI(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	now := time.Now()
	var since int64
	if tuiSince != "" {
		d, err := time.ParseDuration(tuiSince)
		if err != nil {
			return fmt.Errorf("invalid --since %q: %w", tuiSince, err)
		}
		since = now.Add(-d).Unix()
	}

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	loader := func() (tui.Data, error) { return loadStories(st, cfg, since, now) }

	var ideator tui.Ideator
	if cfg.AI.Enabled {
		provider, err := ai.Factory(cfg.AI)
		if err != nil {
			return err
		}
		ideator = storyIdeator(cmd.Context(), st, provider)
	}

	return tui.Run(loader, ideator)
}

func storyIdeator(ctx context.Context, st *store.Store, provider ai.Provider) tui.Ideator {
	return func(c store.DigestCluster) (ai.IdeationResult, error) {
		res, err := provider.Generate(ctx, ai.RequestFromCluster(c))
		if err != nil {
			return ai.IdeationResult{}, err
		}
		return res, saveNote(st, c, provider.Name(), res)
	}
}

func loadStories(st *store.Store, cfg config.Config, since int64, now time.Time) (tui.Data, error) {
	clusters, err := st.DigestClusters(since)
	if err != nil {
		return tui.Data{}, err
	}
	data := tui.Data{
		Scored:    rank.Rank(clusters, cfg.Rank, cfg.Watchlist, now),
		CVEDetail: make(map[string]store.CVE),
		Notes:     make(map[int64]ai.IdeationResult),
		StorePath: cfg.DBPath,
	}
	for _, c := range clusters {
		for _, v := range c.CVEs {
			if _, ok := data.CVEDetail[v.ID]; ok {
				continue
			}
			full, err := st.GetCVE(v.ID)
			if err != nil {
				continue
			}
			data.CVEDetail[v.ID] = full
		}
		if n := len(c.Notes); n > 0 {
			latest := c.Notes[n-1]
			var angles []string
			_ = json.Unmarshal([]byte(latest.AnglesJSON), &angles)
			data.Notes[c.ClusterID] = ai.IdeationResult{Summary: latest.Summary, Why: latest.Why, Angles: angles, Format: latest.Format}
		}
	}
	return data, nil
}
