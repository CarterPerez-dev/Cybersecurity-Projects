/*
©AngelaMos | 2026
ai.go

The ai command, which runs the setup wizard for an AI provider

It can be repeated at any time to change the provider or its key. ideate starts
the same wizard if no provider is set up yet and it runs on a terminal.

Connects to:
  root.go - rootCmd gets the command
  wizard.go - Run asks the questions and saves the answers
*/

package main

import (
	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/nadezhda/internal/setup"
)

var aiCmd = &cobra.Command{
	Use:   "ai",
	Short: "Set up an AI provider for ideation (interactive, re-runnable)",
	RunE: func(cmd *cobra.Command, args []string) error {
		return setup.Run(cmd.InOrStdin(), cmd.OutOrStdout())
	},
}

func init() {
	rootCmd.AddCommand(aiCmd)
}
