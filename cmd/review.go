package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cbomkit/cribrate/internal/app"
	"github.com/cbomkit/cribrate/internal/coverage"
	"github.com/spf13/cobra"
)

// reviewNotice tells the caller whether the profile describes the measured release.
func reviewNotice(writer io.Writer, review coverage.ProfileReview, drift coverage.Drift) {
	if !review.Reviewed {
		switch {
		case len(review.ReviewedVersions) == 0:
			fmt.Fprintf(writer, "Profile records no reviewed versions; run review for %s\n", review.Version)
		default:
			fmt.Fprintf(writer, "Profile is not reviewed for %s (nearest reviewed release: %s)\n", review.Version, review.Nearest)
		}
	}
	for _, alias := range sortedNames(drift.UnresolvedAliases) {
		fmt.Fprintf(writer, "Unresolved alias %s -> %s: signature unavailable, scope is provisional\n", alias, drift.UnresolvedAliases[alias])
	}
	stale := drift.Count - len(drift.Unclassified) - len(drift.UnresolvedAliases)
	if stale > 0 {
		fmt.Fprintf(writer, "Profile drift: %d decisions do not match this release; run review for details\n", stale)
	}
}

func newReviewCommand() *cobra.Command {
	var options app.Options
	var strict bool
	command := &cobra.Command{
		Use:   "review",
		Short: "List profile decisions a library release needs",
		Long: "Inspect a library release and compare its public API with the scope profile.\n" +
			"Lists new types without a decision, decisions for absent types and methods, and\n" +
			"package scopes or factories that no longer apply. When everything is decided,\n" +
			"add the release to the profile's reviewedVersions.",
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, args []string) error {
			if options.Rules == "" || options.Profile == "" || options.Version == "" {
				return fmt.Errorf("--rules, --profile, and --version are required")
			}
			result, err := app.Review(command.Context(), options, command.ErrOrStderr())
			if err != nil {
				return err
			}
			printReview(command.OutOrStdout(), result)
			if options.Output != "" {
				fmt.Fprintf(command.ErrOrStderr(), "Review saved to %s\n", options.Output)
			}
			if strict && (result.Drift.Count > 0 || !result.Review.Reviewed) {
				return fmt.Errorf("profile needs review for %s", options.Version)
			}
			return nil
		},
	}
	home, _ := os.UserHomeDir()
	flags := command.Flags()
	flags.StringVar(&options.Rules, "rules", "", "Detector rule manifest (required)")
	flags.StringVar(&options.Profile, "profile", "", "Library scope profile (required)")
	flags.StringVar(&options.Version, "version", "", "Exact library release (required)")
	flags.StringVar(&options.Output, "output", "", "Write the review as JSON")
	flags.StringVar(&options.Artifact, "artifact", "", "Use a local artifact")
	flags.StringVar(&options.Cache, "cache", filepath.Join(home, ".cache", "cribrate"), "Artifact cache")
	flags.StringVar(&options.Inventory, "inventory", "", "Reuse an inventory verified against --artifact")
	flags.BoolVar(&strict, "strict", false, "Exit with an error unless the release is reviewed and drift-free")
	for _, name := range []string{"rules", "profile", "version"} {
		_ = command.MarkFlagRequired(name)
	}
	return command
}

func printReview(writer io.Writer, result app.ReviewResult) {
	status := "not reviewed"
	if result.Review.Reviewed {
		status = "reviewed"
	}
	fmt.Fprintf(writer, "%s %s: %s", result.Library, result.Review.Version, status)
	if !result.Review.Reviewed && result.Review.Nearest != "" {
		fmt.Fprintf(writer, " (nearest reviewed release: %s)", result.Review.Nearest)
	}
	fmt.Fprintln(writer)
	drift := result.Drift
	section := func(title string, values []string) {
		if len(values) == 0 {
			return
		}
		fmt.Fprintf(writer, "\n%s (%d):\n", title, len(values))
		for _, value := range values {
			fmt.Fprintf(writer, "  %s\n", value)
		}
	}
	unclassified := []string{}
	for _, candidate := range result.Candidates {
		line := candidate.Name
		if len(candidate.EntryPoints) == 0 {
			line += "  [no public creation API]"
		}
		unclassified = append(unclassified, line)
	}
	section("New types without a decision", unclassified)
	section("Selected types absent from this release", drift.AbsentExplicitTypes)
	section("Excluded types absent from this release", drift.AbsentExcludedTypes)
	missing := []string{}
	for _, name := range sortedNames(drift.MissingMethods) {
		missing = append(missing, name+": "+strings.Join(drift.MissingMethods[name], ", "))
	}
	section("Listed methods the release does not declare", missing)
	aliases := []string{}
	for _, alias := range sortedNames(drift.UnresolvedAliases) {
		aliases = append(aliases, alias+" -> "+drift.UnresolvedAliases[alias])
	}
	section("Unresolved aliases without a known signature", aliases)
	section("Package scopes without public types", drift.EmptyPackages)
	section("Factory methods no static member uses", drift.UnusedFactoryMethods)
	section("Contracts absent from the release", drift.UnmatchedContracts)
	if drift.Count == 0 {
		fmt.Fprintln(writer, "\nNo drift: every decision matches this release.")
		if !result.Review.Reviewed {
			fmt.Fprintf(writer, "Add %q to reviewedVersions once the selections are confirmed.\n", result.Review.Version)
		}
		return
	}
	if drift.Count == 1 {
		fmt.Fprint(writer, "\n1 decision to review.")
	} else {
		fmt.Fprintf(writer, "\n%d decisions to review.", drift.Count)
	}
	if drift.Count > len(drift.UnresolvedAliases) {
		fmt.Fprint(writer, " Bound changed decisions with since/until so earlier releases keep their scope.")
	}
	fmt.Fprintln(writer)
}

func sortedNames[V any](values map[string]V) []string {
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
