package python

import (
	"context"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"github.com/cbomkit/cribrate/internal/adapter"
	"github.com/cbomkit/cribrate/internal/coverage"
)

//go:embed cpython.py
var runtimeHelper string

var cpythonRelease = regexp.MustCompile(`^(3\.[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// runtimeInventory snapshots the public signatures of a trusted interpreter.
// No module name, executable path or source code comes from the profile.
func runtimeInventory(ctx context.Context, request adapter.Request) (coverage.Inventory, error) {
	// Keep this path separate from user-supplied packages, which must never be imported.
	if request.Library.Artifact.Coordinates != "hashlib" || len(request.Namespaces) != 1 || request.Namespaces[0].Name != "hashlib" {
		return coverage.Inventory{}, fmt.Errorf("CPython inspection requires hashlib coordinates and namespace")
	}
	if request.ArtifactPath != "" {
		return coverage.Inventory{}, fmt.Errorf("CPython uses an installed interpreter; select it with CRIBRATE_PYTHON instead of --artifact")
	}

	// A suite can select a different interpreter for each minor release.
	release := cpythonRelease.FindStringSubmatch(request.Version)
	if release == nil {
		return coverage.Inventory{}, fmt.Errorf("expected a final CPython release such as 3.12.0, got %q", request.Version)
	}
	key := "CRIBRATE_PYTHON_" + strings.ReplaceAll(release[1], ".", "_")
	python := os.Getenv(key)
	if python == "" {
		python = interpreter()
	}

	// Parse the resulting stub with the same analyzer and checksum checks as a local distribution.
	dir, err := os.MkdirTemp("", "cribrate-cpython-*")
	if err != nil {
		return coverage.Inventory{}, err
	}
	defer os.RemoveAll(dir)
	cmd := exec.CommandContext(ctx, python, "-I", "-S", "-c", runtimeHelper, request.Version, dir)
	if output, err := cmd.CombinedOutput(); err != nil {
		return coverage.Inventory{}, fmt.Errorf("inspect CPython %s with %s (set %s): %w: %s", request.Version, python, key, err, strings.TrimSpace(string(output)))
	}
	return inventory(ctx, request, dir, python)
}
