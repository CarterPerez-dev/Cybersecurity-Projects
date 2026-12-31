/*
©AngelaMos | 2026
config.go

"config" subcommand with rules and show sub-subcommands

Implements "portia config rules" to list every rule ID that rules.enable and
rules.disable accept, with severity coloring, and "portia config show" to print
the active flag and config values, except for scan.depth and scan.since. Both
commands are read-only introspection tools with no side effects.

Connects to:
  cli/root.go - registered as configCmd via rootCmd.AddCommand
  rules/registry.go - calls NewRegistry() and All(), reads EntropyRule
  rules/builtin.go - calls RegisterBuiltins()
  ui/color.go - uses RedBold, Red, Yellow, Cyan, CyanBold, White for display
  ui/printable.go - escapes what printSetting() prints from the config
  ui/symbol.go - uses Shield, Arrow, Diamond constants
*/

package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/portia/internal/rules"
	"github.com/CarterPerez-dev/portia/internal/ui"
)

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Show configuration and rule information",
}

var configRulesCmd = &cobra.Command{
	Use:   "rules",
	Short: "List all available detection rules",
	RunE:  runConfigRules,
}

var configShowCmd = &cobra.Command{
	Use:     "show",
	Short:   "Show active configuration",
	PreRunE: initConfig,
	RunE:    runConfigShow,
}

func init() {
	configCmd.AddCommand(configRulesCmd)
	configCmd.AddCommand(configShowCmd)
}

func runConfigRules(_ *cobra.Command, _ []string) error {
	reg := rules.NewRegistry()
	rules.RegisterBuiltins(reg)

	all := reg.All()
	fmt.Fprintf(os.Stdout, "\n%s %s\n\n", //nolint:errcheck
		ui.Shield,
		ui.CyanBold(fmt.Sprintf(
			"%d detection rules and the entropy scan", len(all),
		)),
	)

	for _, r := range append(all, rules.EntropyRule) {
		sevColor := ui.Cyan
		switch r.Severity.String() {
		case "CRITICAL":
			sevColor = ui.RedBold
		case "HIGH":
			sevColor = ui.Red
		case "MEDIUM":
			sevColor = ui.Yellow
		}

		fmt.Fprintf(os.Stdout, "  %s %-40s %s  %s\n", //nolint:errcheck
			ui.Diamond,
			ui.White(r.ID),
			sevColor(fmt.Sprintf("%-8s", r.Severity)),
			r.Description,
		)
	}

	fmt.Fprintln(os.Stdout) //nolint:errcheck
	return nil
}

func runConfigShow(_ *cobra.Command, _ []string) error {
	fmt.Fprintf(os.Stdout, "\n%s Active Configuration\n\n", //nolint:errcheck
		ui.Arrow)
	printSetting("Format", format)
	printSetting("Verbose", verbose)
	printSetting("No Color", noColor)
	printSetting("HIBP", enableHIBP)
	printSetting("Max Size", fmt.Sprintf("%d bytes", maxSize))
	if len(excludes) > 0 {
		printSetting("Excludes", excludes)
	}
	if len(cfg.Rules.Enable) > 0 {
		printSetting("Enabled", fmt.Sprintf("only %v", cfg.Rules.Enable))
	}
	if len(cfg.Rules.Disable) > 0 {
		printSetting("Disabled", cfg.Rules.Disable)
	}
	allow := cfg.Allowlist
	if len(allow.Paths)+len(allow.Values)+len(allow.Stopwords) > 0 {
		printSetting("Allowlist", fmt.Sprintf(
			"paths %v, values %v, stopwords %v",
			allow.Paths, allow.Values, allow.Stopwords,
		))
	}
	fmt.Fprintln(os.Stdout) //nolint:errcheck
	return nil
}

func printSetting(name string, value any) {
	fmt.Fprintf(os.Stdout, "  %-12s%s\n", //nolint:errcheck
		name+":", ui.Printable(fmt.Sprint(value)))
}
