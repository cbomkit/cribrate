// Package cmd defines the coverage CLI's Cobra commands.
package cmd

import (
	"context"
	"fmt"
	"io"

	"github.com/cbomkit/cbomkit-coverage-cli/internal/app"
	"github.com/spf13/cobra"
)

// NewRootCommand constructs an independent command tree for each invocation.
func NewRootCommand() *cobra.Command {
	// Let the entry point report errors once while Cobra owns command help.
	root := &cobra.Command{
		Use:           "cbomkit-coverage",
		Short:         "Measure crypto-library detection coverage",
		Version:       app.Version,
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(command *cobra.Command, args []string) error {
			return fmt.Errorf("a command is required; use measure, review, or validate")
		},
	}
	root.SetVersionTemplate("{{.Version}}\n")
	root.CompletionOptions.DisableDefaultCmd = true

	// Register the existing commands without process-wide mutable command state.
	root.AddCommand(newMeasureCommand(), newReviewCommand(), newValidateCommand())
	return root
}

// Execute runs the command tree with explicit arguments and output streams.
func Execute(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	root := NewRootCommand()
	root.SetArgs(append([]string{}, args...))
	root.SetOut(stdout)
	root.SetErr(stderr)
	return root.ExecuteContext(ctx)
}
