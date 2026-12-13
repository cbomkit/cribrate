package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/cbomkit/cribrate/internal/coverage"
	"github.com/spf13/cobra"
)

func newValidateCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "validate <" + strings.Join(coverage.Contracts, "|") + "> <file>",
		Short: "Validate a JSON contract",
		Args:  cobra.ExactArgs(2),
		RunE: func(command *cobra.Command, args []string) error {
			// Resolve the bundled contract before confirming validation to the caller.
			data, err := os.ReadFile(args[1])
			if err != nil {
				return err
			}
			if err := coverage.Validate(data, args[0]); err != nil {
				return err
			}

			fmt.Fprintf(command.OutOrStdout(), "Valid %s\n", args[0])
			return nil
		},
	}
}
