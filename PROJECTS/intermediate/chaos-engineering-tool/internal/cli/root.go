/*
©AngelaMos | 2026
root.go

The khaos command tree, with the version and banner commands

NewRoot builds a new tree on every call. The console needs one for each line,
because cobra keeps the flags of the last run in the tree. --no-color wraps
the writer of one command, so the next one in the console has color again.

Key exports:
  NewRoot - returns the root command with every subcommand added
  FlagNoColor - name of the flag that turns color off

Connects to:
  main.go (khaos), shell.go - build a tree for one command or for the console
  experiment.go, configuration.go, history.go - commands around a run
  inject.go, reclaim.go - commands for a single fault and its revert
  doctor.go, targets.go, rangecmd.go, resolvercmd.go, secretcmd.go - the rest
*/

package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/khaos/internal/banner"
	"github.com/CarterPerez-dev/khaos/internal/theme"
	"github.com/CarterPerez-dev/khaos/internal/version"
)

const (
	FlagNoColor = "no-color"

	rootShort = "inject security failures and measure whether controls fail closed"
	rootLong  = `khaos injects controlled security failures into a Docker-scoped target and
measures whether the target failed closed or failed open.

It probes with legitimate and invalid credentials before, during, and after
each fault, then reports the observed security behavior and recovery status.

Run khaos with no arguments in a terminal to open the interactive console.`

	versionShort = "print the khaos version"
	bannerShort  = "print the khaos banner"
	noColorUsage = "disable all color output"

	versionFormat = "%s %s\n"
)

func NewRoot() *cobra.Command {
	root := &cobra.Command{
		Use:               version.Name,
		Short:             rootShort,
		Long:              rootLong,
		SilenceUsage:      true,
		SilenceErrors:     true,
		PersistentPreRunE: honorNoColor,
	}

	root.PersistentFlags().Bool(FlagNoColor, false, noColorUsage)
	root.AddCommand(
		newVersionCmd(),
		newBannerCmd(),
		newDoctorCmd(),
		newTargetsCmd(),
		newInjectCmd(),
		newRangeCmd(),
		newResolverCmd(),
		newSecretMutateCmd(),
		newServeResolverCmd(),
		newCatalogCmd(),
		newPlanCmd(),
		newRunCmd(),
		newRunsCmd(),
		newShowCmd(),
		newFileRunCmd(false),
		newFileRunCmd(true),
		newReclaimCmd(),
		newReapCmd(),
	)

	return root
}

func honorNoColor(cmd *cobra.Command, _ []string) error {
	plain, err := cmd.Flags().GetBool(FlagNoColor)
	if err != nil {
		return err
	}
	if plain {
		cmd.SetOut(theme.Plain(cmd.OutOrStdout()))
	}

	return nil
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: versionShort,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintf(
				cmd.OutOrStdout(),
				versionFormat,
				version.Name,
				version.Version(),
			)
			return err
		},
	}
}

func newBannerCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "banner",
		Short: bannerShort,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return banner.Write(cmd.OutOrStdout())
		},
	}
}
