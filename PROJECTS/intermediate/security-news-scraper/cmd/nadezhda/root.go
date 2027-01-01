/*
©AngelaMos | 2026
root.go

The root command, its global flags, and the order in which settings win

Every command except ai and version begins with loadConfig. It puts the settings
together from the weakest to the strongest: the defaults, what the AI wizard
saved, the config file, the two shell variables for the AI provider and the
Ollama address, and the --db flag. The saved choice stays below the config file,
so a file written by hand wins over an earlier run of the wizard.

Connects to:
  main.go - executes rootCmd
  config.go - Default and Load have the defaults and the config file
  credentials.go - Load returns what the wizard saved
  paths.go - DatabasePath finds the database if no setting names one
  ideate.go - asks isInteractive before it starts the wizard
*/

package main

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/nadezhda/internal/config"
	"github.com/CarterPerez-dev/nadezhda/internal/setup"
)

var (
	flagConfig string
	flagDB     string
)

var rootCmd = &cobra.Command{
	Use:          "nadezhda",
	Short:        "Security news and CVE aggregation engine",
	Long:         "Nadezhda aggregates cybersecurity news, enriches CVEs with CVE Program, CISA KEV, and EPSS intelligence, clusters stories across outlets, and ranks what matters.",
	SilenceUsage: true,
}

func init() {
	rootCmd.PersistentFlags().StringVar(&flagConfig, "config", "", "path to config.yaml (optional)")
	rootCmd.PersistentFlags().StringVar(&flagDB, "db", "", "database path (default nadezhda/nadezhda.db in $XDG_DATA_HOME or ~/.local/share)")
}

func loadConfig() (config.Config, error) {
	saved, err := setup.Load()
	if err != nil {
		return config.Config{}, err
	}
	base := config.Default()
	chooseAI(&base.AI, saved.Provider, saved.QwenURL)

	cfg, err := config.Load(flagConfig, base)
	if err != nil {
		return config.Config{}, err
	}
	chooseAI(&cfg.AI, os.Getenv(setup.EnvProvider), os.Getenv(setup.EnvQwenURL))
	if flagDB != "" {
		cfg.DBPath = flagDB
	}
	if cfg.DBPath == "" {
		cfg.DBPath, err = setup.DatabasePath()
	}
	return cfg, err
}

func chooseAI(cfg *config.AI, provider, qwenURL string) {
	if provider != "" {
		cfg.Enabled = true
		cfg.Provider = provider
	}
	if qwenURL != "" {
		cfg.Qwen.BaseURL = qwenURL
	}
}

func isInteractive(cmd *cobra.Command) bool {
	f, ok := cmd.InOrStdin().(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
