package cmd

import (
	"fmt"
	"html"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/cbomkit/cribrate/internal/app"
	"github.com/cbomkit/cribrate/internal/coverage"
	"github.com/spf13/cobra"
)

// ExitError carries the exit status a command chooses, such as 1 for a coverage regression.
type ExitError struct {
	Code    int
	Message string
}

func (e *ExitError) Error() string {
	return e.Message
}

// Values of --fail-on, from strictest to most lenient.
var failPolicies = []string{"change", "regression", "never"}

func newCheckCommand() *cobra.Command {
	var options app.CheckOptions
	var summary, failOn string
	command := &cobra.Command{
		Use:   "check",
		Short: "Compare a profile suite's coverage with a committed baseline",
		Long: "Measure every release in each profile's reviewedVersions and compare the coverage\n" +
			"with a baseline file. A regression is an entry point that a rule covered in the\n" +
			"baseline, that is still in scope, and that no rule covers now. Scope changes from\n" +
			"profile edits change the percentage without being regressions.\n\n" +
			"--rules and --profiles take files or directories of .json files and can repeat.\n" +
			"Each profile is named by its file name and paired with the manifest of its language.\n" +
			"A baseline describes the whole suite, so a saved baseline drops measurements of\n" +
			"profiles and releases that are no longer supplied.\n\n" +
			"--update rewrites --baseline with the measurement, even a missing or invalid one,\n" +
			"and exits 0 unless --fail-on is given. --save writes the measurement to another\n" +
			"file and keeps gating. Without --update, a missing baseline is an error.\n\n" +
			"Exit status: 0 when the check passes, 1 when coverage fails the --fail-on policy,\n" +
			"and 2 when the check cannot run, such as for invalid input or a failed download.\n" +
			"Files are written before the status is decided, so a failing check keeps them.",
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, args []string) error {
			if len(options.Rules) == 0 || len(options.Profiles) == 0 || options.Baseline == "" {
				return fmt.Errorf("--rules, --profiles, and --baseline are required")
			}
			if !contains(failPolicies, failOn) {
				return fmt.Errorf("--fail-on must be one of %s", strings.Join(failPolicies, ", "))
			}
			if summary != "" {
				if same, err := app.SamePath(summary, options.Baseline); err != nil || same {
					return fmt.Errorf("--summary must not overwrite --baseline")
				}
			}
			if options.Update && !command.Flags().Changed("fail-on") {
				failOn = "never"
			}
			result, err := app.Check(command.Context(), options, command.ErrOrStderr())
			if err != nil {
				return err
			}
			comparison := result.Comparison
			printCheck(command.OutOrStdout(), comparison)
			if options.Output != "" {
				fmt.Fprintf(command.ErrOrStderr(), "Comparison saved to %s\n", options.Output)
			}
			if summary != "" {
				if err := appendFile(summary, markdownCheck(comparison, options.Baseline, options.Update)); err != nil {
					return err
				}
			}
			switch {
			case result.Saved != "":
				fmt.Fprintf(command.ErrOrStderr(), "Baseline saved to %s\n", result.Saved)
			case options.Update || options.Save != "":
				fmt.Fprintln(command.ErrOrStderr(), "Baseline is current")
			}

			// Only coverage outcomes use status 1; every other failure keeps status 2.
			switch {
			case failOn == "never":
			case comparison.Status == coverage.StatusRegressed:
				return &ExitError{Code: 1, Message: fmt.Sprintf("coverage regressed: %s lost", entryPoints(comparison.Lost))}
			case failOn == "change" && (comparison.Status != coverage.StatusUnchanged || !result.Current):
				message := fmt.Sprintf("coverage %s compared with the baseline", comparison.Status)
				if comparison.Status == coverage.StatusUnchanged {
					message = "the baseline encoding or cribrate version differs from this measurement"
				}
				if !options.Update {
					message += "; rerun with --update and commit the baseline"
				}
				return &ExitError{Code: 1, Message: message}
			}
			return nil
		},
	}
	home, _ := os.UserHomeDir()
	flags := command.Flags()
	flags.StringArrayVar(&options.Rules, "rules", nil, "Rule manifest file or directory of manifests, one per language (required, repeatable)")
	flags.StringArrayVar(&options.Profiles, "profiles", nil, "Scope profile file or directory of profiles (required, repeatable)")
	flags.StringVar(&options.Baseline, "baseline", "", "Committed coverage baseline (required)")
	flags.BoolVar(&options.Update, "update", false, "Rewrite --baseline with the measured coverage, creating it if absent")
	flags.StringVar(&options.Save, "save", "", "Write the measured coverage as a baseline to another file")
	flags.StringVar(&failOn, "fail-on", "regression", "Exit 1 on: regression (lost coverage), change (any difference from the baseline), or never; --update defaults to never")
	flags.StringVar(&options.Output, "output", "", "Write the comparison as JSON")
	flags.StringVar(&summary, "summary", "", "Append a Markdown summary, such as to $GITHUB_STEP_SUMMARY")
	flags.StringVar(&options.Reports, "reports", "", "Write each measurement's full report to this directory")
	flags.StringVar(&options.Cache, "cache", filepath.Join(home, ".cache", "cribrate"), "Artifact cache")
	command.MarkFlagsMutuallyExclusive("update", "save")
	for _, name := range []string{"rules", "profiles", "baseline"} {
		_ = command.MarkFlagRequired(name)
	}
	return command
}

func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

// appendFile adds to a file such as $GITHUB_STEP_SUMMARY, which other commands of the
// same step may also write.
func appendFile(path, content string) error {
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	if _, err := file.WriteString(content); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

// summaryEntries bounds each listed measurement, as GitHub limits step summaries to 1 MiB.
const summaryEntries = 50

func entryPoints(count int) string {
	if count == 1 {
		return "1 entry point"
	}
	return fmt.Sprintf("%d entry points", count)
}

func percentText(value *float64) string {
	if value == nil {
		return "N/A"
	}
	return fmt.Sprintf("%.2f%%", *value)
}

func coverageOf(summary *coverage.CoverageSummary) *float64 {
	if summary == nil {
		return nil
	}
	return summary.CoveragePercent
}

// deltaText gives the change in percentage points, or "" when it is zero or a side is absent.
func deltaText(measurement coverage.MeasurementComparison) string {
	before, after := coverageOf(measurement.Baseline), coverageOf(measurement.Current)
	if before == nil || after == nil || *before == *after {
		return ""
	}
	return fmt.Sprintf("%+.2f", *after-*before)
}

// changeText summarizes the entry-point changes behind a measurement's status.
func changeText(measurement coverage.MeasurementComparison) string {
	parts := []string{}
	if len(measurement.Lost) > 0 {
		parts = append(parts, fmt.Sprintf("%d lost", len(measurement.Lost)))
	}
	if len(measurement.Gained) > 0 {
		parts = append(parts, fmt.Sprintf("%d gained", len(measurement.Gained)))
	}
	if count := len(measurement.ScopeAdded) + len(measurement.ScopeRemoved); count > 0 {
		parts = append(parts, fmt.Sprintf("%d in scope, %d out of scope", len(measurement.ScopeAdded), len(measurement.ScopeRemoved)))
	}
	return strings.Join(parts, ", ")
}

func overallText(comparison coverage.Comparison) string {
	switch comparison.Status {
	case coverage.StatusRegressed:
		return fmt.Sprintf("Coverage regressed: %s lost, %d gained", entryPoints(comparison.Lost), comparison.Gained)
	case coverage.StatusImproved:
		return fmt.Sprintf("Coverage improved: %s gained", entryPoints(comparison.Gained))
	case coverage.StatusChanged:
		return "Coverage changed without lost or gained entry points: the scope or the measured releases differ"
	}
	return "Coverage matches the baseline"
}

func printCheck(writer io.Writer, comparison coverage.Comparison) {
	width := 0
	for _, measurement := range comparison.Measurements {
		width = max(width, len(measurement.ID))
	}
	for _, measurement := range comparison.Measurements {
		line := fmt.Sprintf("%-*s  %8s  baseline %8s  %s", width, measurement.ID, percentText(coverageOf(measurement.Current)), percentText(coverageOf(measurement.Baseline)), measurement.Status)
		if changes := changeText(measurement); changes != "" {
			line += ": " + changes
		}
		fmt.Fprintln(writer, line)
		for _, lost := range measurement.Lost {
			fmt.Fprintf(writer, "  lost %s %s\n", lost.Type, lost.EntryPoint)
		}
	}
	fmt.Fprintln(writer)
	fmt.Fprintln(writer, overallText(comparison))
	if comparison.ToolVersion != comparison.BaselineToolVersion && comparison.BaselineToolVersion != "" {
		fmt.Fprintf(writer, "The baseline was measured by cribrate %s and this check by %s; matching changes can change coverage.\n", comparison.BaselineToolVersion, comparison.ToolVersion)
	}
}

// code renders text as inline HTML code, since C# signatures such as ReadOnlySpan`1
// contain backticks that would end a Markdown code span.
func code(text string) string {
	return "<code>" + html.EscapeString(text) + "</code>"
}

// markdownCheck renders the comparison for GitHub step summaries and pull request comments.
func markdownCheck(comparison coverage.Comparison, baseline string, updated bool) string {
	var output strings.Builder
	icon := map[string]string{coverage.StatusRegressed: "❌", coverage.StatusImproved: "📈", coverage.StatusChanged: "🔄", coverage.StatusUnchanged: "✅"}[comparison.Status]
	fmt.Fprintf(&output, "## %s Rule coverage %s\n\n%s.\n\n", icon, comparison.Status, overallText(comparison))
	output.WriteString("| Measurement | Coverage | Baseline | Δ (pp) | Status | Changes |\n| --- | ---: | ---: | ---: | --- | --- |\n")
	for _, measurement := range comparison.Measurements {
		fmt.Fprintf(&output, "| %s | %s | %s | %s | %s | %s |\n", code(measurement.ID), percentText(coverageOf(measurement.Current)),
			percentText(coverageOf(measurement.Baseline)), deltaText(measurement), measurement.Status, changeText(measurement))
	}
	section := func(title string, entries func(coverage.MeasurementComparison) []coverage.EntryPoint) {
		written := false
		for _, measurement := range comparison.Measurements {
			list := entries(measurement)
			if len(list) == 0 {
				continue
			}
			if !written {
				fmt.Fprintf(&output, "\n### %s\n", title)
				written = true
			}
			fmt.Fprintf(&output, "\n<details><summary>%s: %s</summary>\n\n", code(measurement.ID), entryPoints(len(list)))
			for index, entry := range list {
				if index == summaryEntries {
					fmt.Fprintf(&output, "- … and %d more in the comparison JSON\n", len(list)-summaryEntries)
					break
				}
				fmt.Fprintf(&output, "- %s %s\n", code(entry.Type), code(entry.EntryPoint))
			}
			output.WriteString("\n</details>\n")
		}
	}
	section("Lost coverage", func(m coverage.MeasurementComparison) []coverage.EntryPoint { return m.Lost })
	section("Gained coverage", func(m coverage.MeasurementComparison) []coverage.EntryPoint { return m.Gained })
	switch {
	case comparison.Status == coverage.StatusUnchanged:
	case updated:
		fmt.Fprintf(&output, "\n%s was updated with this measurement.\n", code(baseline))
	case comparison.Status == coverage.StatusRegressed:
		fmt.Fprintf(&output, "\nTo accept the loss, record this measurement in %s with %s, or commit the baseline written by %s.\n", code(baseline), code("cribrate check --update"), code("--save"))
	default:
		fmt.Fprintf(&output, "\n%s does not record this measurement yet.\n", code(baseline))
	}
	if comparison.ToolVersion != comparison.BaselineToolVersion && comparison.BaselineToolVersion != "" {
		fmt.Fprintf(&output, "\nThe baseline was measured by cribrate %s and this check by %s.\n", comparison.BaselineToolVersion, comparison.ToolVersion)
	}
	return output.String()
}
