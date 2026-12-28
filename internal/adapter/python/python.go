// Package python inventories Python distributions and CPython's hashlib API.
package python

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/cbomkit/cribrate/internal/adapter"
	"github.com/cbomkit/cribrate/internal/coverage"
)

//go:embed inventory.py
var helper []byte

// Adapter reads distributions statically. CPython profiles use the selected
// interpreter's own hashlib module to discover its native constructors.
type Adapter struct {
	Client *http.Client
}

var _ adapter.Adapter = Adapter{}

var identity = adapter.Identity{Language: "python", Adapter: "python", Version: "4", Separator: ".", SameRelease: sameRelease}
var projectPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)
var versionPattern = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc|\.post|\.dev)[0-9]+)*$`)

// sameRelease compares PEP 440 releases after normalizing trailing zero components.
func sameRelease(requested, actual string) bool {
	return strings.EqualFold(requested, actual) || adapter.NumericRelease(requested, actual)
}

func (a Adapter) Inventory(ctx context.Context, request adapter.Request) (coverage.Inventory, error) {
	if request.Language != "python" || request.Library.Adapter != "python" {
		return coverage.Inventory{}, fmt.Errorf("Python adapter requires language and adapter python")
	}
	if metadata := request.Library.Artifact; metadata != nil && metadata.Ecosystem == "cpython" {
		return runtimeInventory(ctx, request)
	}
	if !versionPattern.MatchString(request.Version) {
		return coverage.Inventory{}, fmt.Errorf("expected a PyPI release such as 46.0.3, got %q", request.Version)
	}
	if request.InventoryPath != "" && request.ArtifactPath == "" {
		return coverage.Inventory{}, fmt.Errorf("--inventory requires the original --artifact for checksum verification")
	}
	artifact, err := a.resolve(ctx, request)
	if err != nil {
		return coverage.Inventory{}, err
	}
	return inventory(ctx, request, artifact, interpreter())
}

func inventory(ctx context.Context, request adapter.Request, artifact, python string) (coverage.Inventory, error) {
	// Both archives and runtime snapshots bind saved inventories to their original inputs.
	digest, err := digestOf(artifact)
	if err != nil {
		return coverage.Inventory{}, err
	}

	// Reuse a saved inventory or analyze the artifact's Python declarations.
	var inventory coverage.Inventory
	if request.InventoryPath != "" {
		if _, err := coverage.Load(request.InventoryPath, "api-inventory", &inventory); err != nil {
			return coverage.Inventory{}, err
		}
	} else {
		raw, err := inspect(ctx, artifact, python, request)
		if err != nil {
			return coverage.Inventory{}, err
		}
		inventory, err = normalize(raw, request, digest)
		if err != nil {
			return coverage.Inventory{}, err
		}
		data, err := json.Marshal(inventory)
		if err != nil {
			return coverage.Inventory{}, err
		}
		if err := coverage.Validate(data, "api-inventory"); err != nil {
			return coverage.Inventory{}, err
		}
	}

	// Check the requested release and scope on both paths.
	if err := adapter.Verify(inventory, request, digest, identity); err != nil {
		return coverage.Inventory{}, err
	}
	return inventory, nil
}

// release is the subset of PyPI's JSON API used to select one distribution file.
type release struct {
	URLs []releaseFile `json:"urls"`
}

type releaseFile struct {
	Filename    string            `json:"filename"`
	URL         string            `json:"url"`
	PackageType string            `json:"packagetype"`
	Digests     map[string]string `json:"digests"`
	Yanked      bool              `json:"yanked"`
}

func isSdist(name string) bool {
	return strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".zip")
}

var python3Tag = regexp.MustCompile(`(^|\.)[a-z]+3[0-9]*(\.|$)`)

// rank prefers Python 3 wheels, even for other platforms: we read
// sources and stubs without loading native code. Negative ranks are unsupported.
func (file releaseFile) rank() int {
	if file.PackageType == "sdist" && isSdist(file.Filename) {
		return 4
	}
	stem, wheel := strings.CutSuffix(file.Filename, ".whl")
	if file.PackageType != "bdist_wheel" || !wheel {
		return -1
	}
	// The last three fields are interpreter, ABI and platform. The interpreter
	// field may contain multiple dot-separated tags, e.g. py2.py3.
	parts := strings.Split(stem, "-")
	n := len(parts)
	if n < 5 || !python3Tag.MatchString(parts[n-3]) {
		return -1
	}
	abi, platform := parts[n-2], parts[n-1]
	switch {
	case abi == "none" && platform == "any":
		return 0
	case abi == "abi3" && strings.Contains(platform, "manylinux") && strings.Contains(platform, "x86_64"):
		return 1
	case abi == "abi3":
		return 2
	default:
		return 3
	}
}

func (r release) preferredFile() *releaseFile {
	var best *releaseFile
	var bestRank int
	for i := range r.URLs {
		file := &r.URLs[i]
		rank := file.rank()
		if file.Yanked || rank < 0 {
			continue
		}
		if best == nil || rank < bestRank || rank == bestRank && file.Filename < best.Filename {
			best, bestRank = file, rank
		}
	}
	return best
}

func (a Adapter) resolve(ctx context.Context, request adapter.Request) (string, error) {
	if request.ArtifactPath != "" {
		return adapter.LocalArtifact(request.ArtifactPath, true)
	}
	metadata := request.Library.Artifact
	if metadata == nil {
		return "", fmt.Errorf("library artifact metadata is unavailable; supply --artifact or declare artifact {ecosystem: pypi, coordinates: <project>} in the profile")
	}
	if metadata.Ecosystem != "pypi" {
		return "", fmt.Errorf("Python artifact download supports PyPI; supply --artifact for a local artifact")
	}
	if !projectPattern.MatchString(metadata.Coordinates) {
		return "", fmt.Errorf("invalid PyPI project name %q", metadata.Coordinates)
	}
	client := a.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	project := strings.ToLower(metadata.Coordinates)
	index := "https://pypi.org/pypi/" + project + "/" + request.Version + "/json"
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, index, nil)
	if err != nil {
		return "", err
	}
	response, err := client.Do(httpRequest)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("PyPI release %s %s: %s", project, request.Version, response.Status)
	}
	var document release
	if err := json.NewDecoder(io.LimitReader(response.Body, 64<<20)).Decode(&document); err != nil {
		return "", err
	}

	chosen := document.preferredFile()
	if chosen == nil {
		return "", fmt.Errorf("PyPI release %s %s has no usable Python 3 wheel or supported sdist (.tar.gz or .zip)", project, request.Version)
	}
	if strings.ContainsAny(chosen.Filename, `/\`) || !strings.HasPrefix(chosen.URL, "https://") {
		return "", fmt.Errorf("unexpected PyPI file %q", chosen.Filename)
	}
	expected := chosen.Digests["sha256"]
	destination, err := adapter.CachePath(request.CacheDirectory, "pypi", project, request.Version, chosen.Filename)
	if err != nil {
		return "", err
	}
	verify := func(path string) error {
		if expected == "" {
			return fmt.Errorf("PyPI did not publish a SHA-256 digest for %s", chosen.Filename)
		}
		actual, err := coverage.FileSHA256(path)
		if err != nil {
			return err
		}
		if actual != expected {
			return fmt.Errorf("%s has SHA-256 %s, PyPI declares %s", path, actual, expected)
		}
		return nil
	}
	if err := adapter.Fetch(ctx, a.Client, chosen.URL, destination, verify); err != nil {
		return "", err
	}

	// The index is consulted on every run, so cached bytes are checked against it too.
	return destination, verify(destination)
}

func format(artifact string) (string, error) {
	info, err := os.Stat(artifact)
	if err != nil {
		return "", err
	}
	switch {
	case info.IsDir():
		return "directory", nil
	case strings.HasSuffix(artifact, ".whl"):
		return "wheel", nil
	case isSdist(artifact):
		return "sdist", nil
	}
	return "", fmt.Errorf("Python artifact must be a wheel (.whl), sdist (.tar.gz or .zip), or source directory")
}

// digestOf identifies an archive by its bytes or a directory by its Python sources and stubs.
func digestOf(artifact string) (string, error) {
	kind, err := format(artifact)
	if err != nil {
		return "", err
	}
	if kind != "directory" {
		return coverage.FileSHA256(artifact)
	}
	return adapter.TreeDigest(artifact, func(relative string) bool {
		base := path.Base(relative)
		return strings.HasSuffix(base, ".py") || strings.HasSuffix(base, ".pyi") || base == "PKG-INFO" || base == "METADATA"
	}, func(name string) bool {
		return name == "__pycache__" || strings.HasPrefix(name, ".")
	})
}

// verifyArchive rejects archives the helper would refuse before starting Python.
func verifyArchive(artifact, kind string) error {
	switch {
	case kind == "directory":
		return nil
	case kind == "wheel" || strings.HasSuffix(artifact, ".zip"):
		archive, err := zip.OpenReader(artifact)
		if err != nil {
			return err
		}
		defer archive.Close()
		if kind == "sdist" {
			return nil
		}
		for _, file := range archive.File {
			if strings.HasSuffix(file.Name, ".dist-info/METADATA") {
				return nil
			}
		}
		return fmt.Errorf("wheel has no .dist-info/METADATA")
	case kind == "sdist":
		file, err := os.Open(artifact)
		if err != nil {
			return err
		}
		defer file.Close()
		compressed, err := gzip.NewReader(file)
		if err != nil {
			return err
		}
		_, err = tar.NewReader(compressed).Next()
		return err
	}
	return nil
}

type raw struct {
	Distribution struct {
		Name    *string `json:"name"`
		Version *string `json:"version"`
	} `json:"distribution"`
	PythonVersion     string               `json:"pythonVersion"`
	Namespaces        []coverage.Namespace `json:"namespaces"`
	Modules           []string             `json:"modules"`
	OpaqueModules     []string             `json:"opaqueModules"`
	Unresolved        []string             `json:"unresolved"`
	UnresolvedAliases map[string]string    `json:"unresolvedAliases"`
	Types             []coverage.Type      `json:"types"`
	Members           []coverage.Member    `json:"members"`
	DirectMembers     []coverage.Member    `json:"directMembers"`
	Hierarchy         map[string][]string  `json:"hierarchy"`
	Aliases           map[string]string    `json:"aliases"`
	Symbols           []string             `json:"symbols"`
}

func interpreter() string {
	if configured := os.Getenv("CRIBRATE_PYTHON"); configured != "" {
		return configured
	}
	return "python3"
}

func inspect(ctx context.Context, artifact, python string, request adapter.Request) (raw, error) {
	kind, err := format(artifact)
	if err != nil {
		return raw{}, err
	}
	if err := verifyArchive(artifact, kind); err != nil {
		return raw{}, err
	}
	if len(request.Namespaces) == 0 {
		return raw{}, fmt.Errorf("Python inventory needs at least one module namespace")
	}
	temporary, err := os.MkdirTemp("", "cribrate-python-*")
	if err != nil {
		return raw{}, err
	}
	defer os.RemoveAll(temporary)
	script := filepath.Join(temporary, "inventory.py")
	requestFile := filepath.Join(temporary, "request.json")
	output := filepath.Join(temporary, "inventory.json")
	namespaces := []coverage.Namespace{}
	for _, scope := range request.Namespaces {
		namespaces = append(namespaces, coverage.Namespace{Name: scope.Name, Recursive: scope.Recursive})
	}
	document, err := json.Marshal(map[string]any{"archive": artifact, "format": kind, "namespaces": namespaces})
	if err != nil {
		return raw{}, err
	}
	if err := os.WriteFile(script, helper, 0600); err != nil {
		return raw{}, err
	}
	if err := os.WriteFile(requestFile, document, 0600); err != nil {
		return raw{}, err
	}

	// Isolated mode keeps user site packages and PYTHON* variables out of the analysis.
	command := exec.CommandContext(ctx, python, "-I", "-S", script, requestFile, output)
	var stderr bytes.Buffer
	command.Stdout = request.Log
	command.Stderr = &stderr
	if request.Log != nil {
		command.Stderr = io.MultiWriter(&stderr, request.Log)
	}
	if err := command.Run(); err != nil {
		message := strings.TrimSpace(stderr.String())
		if index := strings.LastIndex(message, "\n"); index >= 0 {
			message = message[index+1:]
		}
		return raw{}, fmt.Errorf("Python inventory failed (Python 3.9+ required; set CRIBRATE_PYTHON to choose an interpreter): %w: %s", err, message)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		return raw{}, err
	}
	var result raw
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		return raw{}, fmt.Errorf("Python helper output: %w", err)
	}
	if request.Log != nil {
		if len(result.OpaqueModules) > 0 {
			fmt.Fprintf(request.Log, "Compiled modules without stubs are not inventoried: %s\n", strings.Join(result.OpaqueModules, ", "))
		}
		if len(result.Unresolved) > 0 {
			fmt.Fprintf(request.Log, "%d public names could not be resolved statically\n", len(result.Unresolved))
		}
	}
	return result, nil
}

// normalize converts the helper's private output into the public inventory contract.
func normalize(result raw, request adapter.Request, digest string) (coverage.Inventory, error) {
	version := ""
	if result.Distribution.Version != nil {
		version = *result.Distribution.Version
	}
	if version == "" {
		if request.ArtifactPath == "" {
			return coverage.Inventory{}, fmt.Errorf("distribution metadata has no version")
		}
		return coverage.Inventory{}, fmt.Errorf("source directory has no PKG-INFO; the requested release cannot be verified")
	}
	if metadata := request.Library.Artifact; metadata != nil && metadata.Ecosystem == "pypi" && result.Distribution.Name != nil {
		if canonicalName(*result.Distribution.Name) != canonicalName(metadata.Coordinates) {
			return coverage.Inventory{}, fmt.Errorf("artifact distribution %q differs from the declared project %q", *result.Distribution.Name, metadata.Coordinates)
		}
	}
	symbols := map[string]bool{}
	for _, name := range append(append([]string{}, result.Symbols...), result.Modules...) {
		symbols[name] = true
	}
	inventory := coverage.Inventory{
		SchemaVersion: 3, Language: "python", Library: coverage.InventoryLibrary{ID: request.Library.ID, Version: version},
		Adapter: coverage.Producer{Name: identity.Adapter, Version: identity.Version}, Runtime: coverage.Producer{Name: "python-ast", Version: result.PythonVersion},
		ArtifactVersion: version, ArtifactSHA256: digest, NamespaceSeparator: ".", UniversalTypes: []string{"object", "typing.Any"},
		Namespaces: result.Namespaces, Symbols: sortedKeys(symbols), Hierarchy: result.Hierarchy, Types: result.Types, Members: result.Members,
		DirectMembers: result.DirectMembers, UnresolvedAliases: result.UnresolvedAliases,
	}
	if inventory.Types == nil {
		inventory.Types = []coverage.Type{}
	}
	if inventory.Members == nil {
		inventory.Members = []coverage.Member{}
	}
	if inventory.Hierarchy == nil {
		inventory.Hierarchy = map[string][]string{}
	}
	if len(result.Aliases) > 0 {
		inventory.Aliases = result.Aliases
	}
	return inventory, nil
}

var separatorRun = regexp.MustCompile(`[-_.]+`)

// canonicalName applies PEP 503 normalization, so Foo_Bar and foo-bar name one project.
func canonicalName(name string) string {
	return separatorRun.ReplaceAllString(strings.ToLower(name), "-")
}

func sortedKeys(values map[string]bool) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
