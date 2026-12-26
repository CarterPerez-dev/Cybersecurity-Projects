/*
©AngelaMos | 2026
keygen.go

Generate and persist the SSH host keys

Replaces the keys that serve creates on its first start, which gives the
SSH honeypot a new identity. Both commands find them through the same
configuration.
*/

package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/hive/internal/sshd"
)

func newKeygenCmd() *cobra.Command {
	var outputPath string

	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate the SSH host keys",
		RunE: func(cmd *cobra.Command, args []string) error {
			if outputPath == "" {
				cfg, err := loadConfig()
				if err != nil {
					return fmt.Errorf("loading config: %w", err)
				}
				outputPath = cfg.SSH.HostKeyPath
			}

			files, err := sshd.GenerateHostKeys(outputPath)
			if err != nil {
				return err
			}
			for _, file := range files {
				fmt.Printf("  Host key written to %s\n", file)
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(
		&outputPath,
		"output", "o",
		"",
		"Path of the Ed25519 key, the others are written next to it "+
			"(default: the path in the configuration)",
	)

	return cmd
}
