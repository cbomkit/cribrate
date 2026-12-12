// Package golang inventories exported Go package APIs by parsing module sources.
package golang

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"go/build"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"github.com/cbomkit/cbomkit-coverage-cli/internal/adapter"
	"github.com/cbomkit/cbomkit-coverage-cli/internal/coverage"
)

// Adapter reads Go standard library or module sources without compiling them.
// The standard library is identified by the coordinates "std".
type Adapter struct {
	Client *http.Client
}

var _ adapter.Adapter = Adapter{}

// The platform fixes build constraints so the inventory does not depend on the host.
const targetOS, targetArch = "linux", "amd64"

var identity = adapter.Identity{Language: "go", Adapter: "go", Version: "1", Separator: "/", SameRelease: sameRelease}
var modulePattern = regexp.MustCompile(`^[a-z0-9.\-]+(?:/[A-Za-z0-9_.\-~]+)+$`)
var versionPattern = regexp.MustCompile(`^v?[0-9]+(?:\.[0-9]+)*(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?$`)

func sameRelease(requested, actual string) bool {
	return strings.TrimPrefix(requested, "v") == strings.TrimPrefix(actual, "v") || adapter.NumericRelease(strings.TrimPrefix(requested, "v"), strings.TrimPrefix(actual, "v"))
}

func (a Adapter) Inventory(ctx context.Context, request adapter.Request) (coverage.Inventory, error) {
	if request.Language != "go" || request.Library.Adapter != "go" {
		return coverage.Inventory{}, fmt.Errorf("Go adapter requires language and adapter go")
	}
	if !versionPattern.MatchString(request.Version) {
		return coverage.Inventory{}, fmt.Errorf("expected a Go release such as 1.24.0 or a module version such as v0.31.0, got %q", request.Version)
	}
	metadata := request.Library.Artifact
	if metadata == nil {
		return coverage.Inventory{}, fmt.Errorf("library artifact metadata is unavailable; declare artifact {ecosystem: go, coordinates: std or a module path} in the profile")
	}
	if metadata.Ecosystem != "go" {
		return coverage.Inventory{}, fmt.Errorf("Go adapter requires artifact ecosystem go")
	}
	module := metadata.Coordinates
	if module != "std" && !modulePattern.MatchString(module) {
		return coverage.Inventory{}, fmt.Errorf("Go artifact coordinates must be std or a module path, got %q", module)
	}
	if request.InventoryPath != "" && request.ArtifactPath == "" {
		return coverage.Inventory{}, fmt.Errorf("--inventory requires the original --artifact for checksum verification")
	}
	artifact, err := a.resolve(ctx, request, module)
	if err != nil {
		return coverage.Inventory{}, err
	}
	digest, err := digestOf(artifact)
	if err != nil {
		return coverage.Inventory{}, err
	}

	var inventory coverage.Inventory
	if request.InventoryPath != "" {
		if _, err := coverage.Load(request.InventoryPath, "api-inventory", &inventory); err != nil {
			return coverage.Inventory{}, err
		}
	} else {
		root, release, cleanup, err := open(artifact, module, request.Version)
		if err != nil {
			return coverage.Inventory{}, err
		}
		defer cleanup()
		inventory, err = inspect(root, module, release, request)
		if err != nil {
			return coverage.Inventory{}, err
		}
		inventory.ArtifactSHA256 = digest
		data, err := json.Marshal(inventory)
		if err != nil {
			return coverage.Inventory{}, err
		}
		if err := coverage.Validate(data, "api-inventory"); err != nil {
			return coverage.Inventory{}, err
		}
	}
	if err := adapter.Verify(inventory, request, digest, identity); err != nil {
		return coverage.Inventory{}, err
	}
	return inventory, nil
}

func (a Adapter) resolve(ctx context.Context, request adapter.Request, module string) (string, error) {
	if request.ArtifactPath != "" {
		return adapter.LocalArtifact(request.ArtifactPath, true)
	}
	if module == "std" {
		release := "go" + strings.TrimPrefix(request.Version, "go")
		destination, err := adapter.CachePath(request.CacheDirectory, "golang", release, release+".src.tar.gz")
		if err != nil {
			return "", err
		}
		return destination, adapter.Fetch(ctx, a.Client, "https://go.dev/dl/"+release+".src.tar.gz", destination, func(path string) error {
			_, err := releaseOfArchive(path)
			return err
		})
	}
	version := "v" + strings.TrimPrefix(request.Version, "v")
	escaped, err := escapePath(module)
	if err != nil {
		return "", err
	}
	destination, err := adapter.CachePath(request.CacheDirectory, "go", escaped, "@v", version+".zip")
	if err != nil {
		return "", err
	}
	return destination, adapter.Fetch(ctx, a.Client, "https://proxy.golang.org/"+escaped+"/@v/"+version+".zip", destination, func(path string) error {
		archive, err := zip.OpenReader(path)
		if err != nil {
			return err
		}
		defer archive.Close()
		prefix := module + "@" + version + "/"
		for _, file := range archive.File {
			if !strings.HasPrefix(file.Name, prefix) {
				return fmt.Errorf("module zip entry %q lies outside %s", file.Name, prefix)
			}
		}
		return nil
	})
}

// escapePath applies the module proxy's case encoding: uppercase letters become !lower.
func escapePath(module string) (string, error) {
	var builder strings.Builder
	for _, character := range module {
		if character >= 'A' && character <= 'Z' {
			builder.WriteByte('!')
			builder.WriteRune(character + ('a' - 'A'))
		} else {
			builder.WriteRune(character)
		}
	}
	return builder.String(), nil
}

// digestOf identifies an archive by its bytes or a source directory by its Go files.
func digestOf(artifact string) (string, error) {
	info, err := os.Stat(artifact)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return coverage.FileSHA256(artifact)
	}
	return adapter.TreeDigest(artifact, func(relative string) bool {
		base := path.Base(relative)
		return strings.HasSuffix(base, ".go") || base == "go.mod" || base == "VERSION"
	}, nil)
}

func releaseOfArchive(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		return "", err
	}
	archive := tar.NewReader(compressed)
	for {
		header, err := archive.Next()
		if err == io.EOF {
			return "", fmt.Errorf("Go source archive has no go/VERSION file")
		}
		if err != nil {
			return "", err
		}
		if header.Name == "go/VERSION" {
			data, err := io.ReadAll(io.LimitReader(archive, 4096))
			if err != nil {
				return "", err
			}
			return firstLine(data), nil
		}
	}
}

func firstLine(data []byte) string {
	line, _, _ := strings.Cut(string(data), "\n")
	return strings.TrimSpace(line)
}

// open extracts an archive and returns the directory holding package import paths.
func open(artifact, module, version string) (string, string, func(), error) {
	info, err := os.Stat(artifact)
	if err != nil {
		return "", "", nil, err
	}
	if info.IsDir() {
		return directoryRoot(artifact, module, version, false)
	}
	temporary, err := os.MkdirTemp("", "coverage-go-*")
	if err != nil {
		return "", "", nil, err
	}
	cleanup := func() { os.RemoveAll(temporary) }
	if strings.HasSuffix(artifact, ".zip") {
		err = extractZip(artifact, temporary)
	} else {
		err = extractTar(artifact, temporary)
	}
	if err != nil {
		cleanup()
		return "", "", nil, err
	}
	root, release, _, err := directoryRoot(temporary, module, version, true)
	if err != nil {
		cleanup()
		return "", "", nil, err
	}
	return root, release, cleanup, nil
}

// directoryRoot locates GOROOT/src for std or the module root for a module. A module's
// release is taken only from a module zip's module@version prefix, which the proxy
// format guarantees; a plain source tree carries no release and cannot be verified.
func directoryRoot(directory, module, version string, extracted bool) (string, string, func(), error) {
	noop := func() {}
	if module == "std" {
		for _, candidate := range []string{directory, filepath.Join(directory, "go")} {
			data, err := os.ReadFile(filepath.Join(candidate, "VERSION"))
			if err == nil {
				return filepath.Join(candidate, "src"), strings.TrimPrefix(firstLine(data), "go"), noop, nil
			}
		}
		return "", "", nil, fmt.Errorf("Go standard library artifact must be a GOROOT or go<version>.src.tar.gz containing VERSION")
	}
	if !extracted {
		return "", "", nil, fmt.Errorf("a Go module source tree has no verifiable release; supply the proxy module zip (%s@<version>.zip) or omit --artifact", module)
	}
	entries, err := os.ReadDir(filepath.Join(directory, filepath.FromSlash(path.Dir(module))))
	if err != nil {
		return "", "", nil, fmt.Errorf("Go module zip has no %s@<version>/ root", module)
	}
	release := ""
	for _, entry := range entries {
		if candidate, ok := strings.CutPrefix(entry.Name(), path.Base(module)+"@"); ok && entry.IsDir() {
			if release != "" {
				return "", "", nil, fmt.Errorf("Go module zip contains several versions of %s", module)
			}
			release = candidate
		}
	}
	if release == "" {
		return "", "", nil, fmt.Errorf("Go module zip has no %s@<version>/ root", module)
	}
	directory = filepath.Join(directory, filepath.FromSlash(module)+"@"+release)
	data, err := os.ReadFile(filepath.Join(directory, "go.mod"))
	if err != nil {
		return "", "", nil, fmt.Errorf("Go module artifact has no go.mod: %w", err)
	}
	declared := ""
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "module" {
			declared = strings.Trim(fields[1], `"`)
		}
	}
	if declared != module {
		return "", "", nil, fmt.Errorf("go.mod declares module %q, expected %q", declared, module)
	}
	return directory, release, noop, nil
}

func safeName(name string) (string, error) {
	if strings.Contains(name, `\`) || !filepath.IsLocal(filepath.FromSlash(name)) {
		return "", fmt.Errorf("archive entry %q escapes the extraction directory", name)
	}
	return filepath.FromSlash(path.Clean(name)), nil
}

func extractZip(archivePath, destination string) error {
	archive, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer archive.Close()
	for _, file := range archive.File {
		name, err := safeName(file.Name)
		if err != nil {
			return err
		}
		if file.FileInfo().IsDir() || !wanted(name) {
			continue
		}
		if err := writeFile(filepath.Join(destination, name), func() (io.ReadCloser, error) { return file.Open() }); err != nil {
			return err
		}
	}
	return nil
}

func extractTar(archivePath, destination string) error {
	file, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	archive := tar.NewReader(compressed)
	for {
		header, err := archive.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name, err := safeName(header.Name)
		if err != nil {
			return err
		}
		if header.Typeflag != tar.TypeReg || !wanted(name) {
			continue
		}
		if err := writeFile(filepath.Join(destination, name), func() (io.ReadCloser, error) { return io.NopCloser(archive), nil }); err != nil {
			return err
		}
	}
}

// wanted keeps only files that affect the exported API of non-test packages.
func wanted(name string) bool {
	base := filepath.Base(name)
	if base == "VERSION" || base == "go.mod" {
		return true
	}
	return strings.HasSuffix(base, ".go") && !strings.HasSuffix(base, "_test.go") && !strings.Contains(filepath.ToSlash(name), "/testdata/")
}

// maxSource bounds one extracted source file; generated Go tables stay far below it.
const maxSource = 64 << 20

func writeFile(destination string, open func() (io.ReadCloser, error)) error {
	if err := os.MkdirAll(filepath.Dir(destination), 0755); err != nil {
		return err
	}
	reader, err := open()
	if err != nil {
		return err
	}
	defer reader.Close()
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	written, err := io.Copy(output, io.LimitReader(reader, maxSource+1))
	if err == nil && written > maxSource {
		err = fmt.Errorf("archive entry %s exceeds %d bytes", destination, maxSource)
	}
	if err != nil {
		output.Close()
		return err
	}
	return output.Close()
}

// packages lists import paths under root that fall inside the requested namespaces.
func packages(root, module string, namespaces []coverage.Namespace) ([]string, error) {
	found := []string{}
	err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			return nil
		}
		relative, _ := filepath.Rel(root, name)
		relative = filepath.ToSlash(relative)
		base := entry.Name()
		if relative != "." && (base == "testdata" || base == "vendor" || strings.HasPrefix(base, ".") || strings.HasPrefix(base, "_")) {
			return filepath.SkipDir
		}
		if module != "std" && relative != "." {
			if _, err := os.Stat(filepath.Join(name, "go.mod")); err == nil {
				return filepath.SkipDir
			}
		}
		importPath := relative
		if module != "std" {
			importPath = module
			if relative != "." {
				importPath += "/" + relative
			}
		}
		if relative == "." && module == "std" {
			return nil
		}
		for _, scope := range namespaces {
			if coverage.MatchesNamespace(importPath, scope, "/") {
				found = append(found, importPath)
				break
			}
		}
		return nil
	})
	sort.Strings(found)
	return found, err
}

// importPathPublic excludes internal and vendored packages, which callers cannot import.
func importPathPublic(importPath string) bool {
	for _, part := range strings.Split(importPath, "/") {
		if part == "internal" || part == "vendor" {
			return false
		}
	}
	return true
}

func inspect(root, module, release string, request adapter.Request) (coverage.Inventory, error) {
	context := build.Default
	context.GOOS, context.GOARCH, context.CgoEnabled = targetOS, targetArch, false
	context.GOROOT, context.GOPATH = "", ""
	context.ReleaseTags = releaseTags(release, module)
	imports, err := packages(root, module, request.Namespaces)
	if err != nil {
		return coverage.Inventory{}, err
	}
	collector := newCollector()
	for _, importPath := range imports {
		if !importPathPublic(importPath) {
			continue
		}
		directory := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(strings.TrimPrefix(importPath, module), "/")))
		if module == "std" {
			directory = filepath.Join(root, filepath.FromSlash(importPath))
		}
		pkg, err := context.ImportDir(directory, 0)
		if _, ok := err.(*build.NoGoError); ok {
			continue
		}
		if err != nil {
			return coverage.Inventory{}, fmt.Errorf("Go package %s: %w", importPath, err)
		}
		if pkg.Name == "main" || strings.HasSuffix(pkg.Name, "_test") {
			continue
		}
		if err := collector.add(importPath, directory, pkg.GoFiles); err != nil {
			return coverage.Inventory{}, err
		}
	}

	// A misspelled or absent namespace must fail rather than shrink the denominator.
	for _, scope := range request.Namespaces {
		found := false
		for _, importPath := range collector.modules {
			found = found || coverage.MatchesNamespace(importPath, scope, "/")
		}
		if !found {
			return coverage.Inventory{}, fmt.Errorf("no public Go package matches requested namespace %q in this artifact", scope.Name)
		}
	}
	goVersion := strings.TrimPrefix(runtime.Version(), "go")
	inventory := collector.inventory()
	inventory.SchemaVersion, inventory.Language = 1, "go"
	inventory.Library = coverage.InventoryLibrary{ID: request.Library.ID, Version: release}
	inventory.Adapter = coverage.Producer{Name: "go", Version: "1"}
	inventory.Runtime = coverage.Producer{Name: "go/parser " + targetOS + "/" + targetArch, Version: goVersion}
	inventory.ArtifactVersion = release
	inventory.NamespaceSeparator = "/"
	inventory.Namespaces = request.Namespaces
	if len(inventory.Namespaces) == 0 {
		return coverage.Inventory{}, fmt.Errorf("Go inventory needs at least one package namespace")
	}
	for index := range inventory.Namespaces {
		inventory.Namespaces[index].Reason = ""
	}
	return inventory, nil
}

// releaseTags enables go1.N build tags up to the inspected toolchain release.
func releaseTags(release, module string) []string {
	minor := 0
	if module == "std" {
		parts := strings.Split(strings.TrimPrefix(release, "go"), ".")
		if len(parts) >= 2 {
			fmt.Sscanf(parts[1], "%d", &minor)
		}
	}
	if minor == 0 {
		fmt.Sscanf(strings.Split(strings.TrimPrefix(runtime.Version(), "go1."), ".")[0], "%d", &minor)
	}
	tags := []string{}
	for index := 1; index <= minor; index++ {
		tags = append(tags, fmt.Sprintf("go1.%d", index))
	}
	return tags
}
