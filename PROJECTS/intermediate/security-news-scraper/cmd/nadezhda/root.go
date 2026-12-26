// ©AngelaMos | 2026
// root.go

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
	Long:         "Nadezhda aggregates cybersecurity news, enriches CVEs with NVD, CISA KEV, and EPSS intelligence, clusters stories across outlets, and ranks what matters.",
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
	base.Enrich.NVDAPIKey = saved.NVDKey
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
