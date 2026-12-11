package cmd

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/cbomkit/cbomkit-coverage-cli/internal/app"
	"github.com/spf13/cobra"
)

func newMeasureCommand() *cobra.Command {
	// Keep flag state local so repeated executions start with fresh options.
	var options app.Options
	command := &cobra.Command{
		Use:   "measure",
		Short: "Print coverage and write JSON gaps",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, args []string) error {
			// Reject explicitly empty required values before any artifact acquisition.
			if options.Rules == "" || options.Profile == "" || options.Version == "" || options.Output == "" {
				return fmt.Errorf("--rules, --profile, --version, and --output are required")
			}
			report, err := app.Measure(command.Context(), options, command.ErrOrStderr())
			if err != nil {
				return err
			}

			// Keep stdout script-friendly and publish operational notices on stderr.
			if report.CoveragePercent == nil {
				fmt.Fprintln(command.OutOrStdout(), "N/A")
			} else {
				fmt.Fprintf(command.OutOrStdout(), "%.2f%%\n", *report.CoveragePercent)
			}
			fmt.Fprintf(command.ErrOrStderr(), "JSON gaps saved to %s\n", options.Output)
			if report.Algorithms.Provisional {
				fmt.Fprintf(command.ErrOrStderr(), "Scope is provisional: %d types need classification\n", report.Algorithms.Unclassified)
			}
			return nil
		},
	}

	// Preserve flag names and defaults used by existing scripts.
	home, _ := os.UserHomeDir()
	flags := command.Flags()
	flags.StringVar(&options.Rules, "rules", "", "Detector rule manifest (required)")
	flags.StringVar(&options.Profile, "profile", "", "Library scope profile (required)")
	flags.StringVar(&options.Version, "version", "", "Exact library release (required)")
	flags.StringVar(&options.Output, "output", "", "Coverage JSON destination (required)")
	flags.StringVar(&options.Jar, "jar", "", "Use an existing local Java artifact")
	flags.StringVar(&options.Cache, "cache", filepath.Join(home, ".cache", "cbomkit-coverage"), "Artifact cache")
	flags.StringVar(&options.Inventory, "inventory", "", "Reuse an inventory verified against --jar")
	flags.StringVar(&options.SaveInventory, "save-inventory", "", "Save versioned API metadata")
	for _, name := range []string{"rules", "profile", "version", "output"} {
		_ = command.MarkFlagRequired(name)
	}
	return command
}
