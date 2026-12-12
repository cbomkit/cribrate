// Package csharp inventories public .NET APIs by reading assembly metadata from NuGet packages.
package csharp

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/cbomkit/cbomkit-coverage-cli/internal/adapter"
	"github.com/cbomkit/cbomkit-coverage-cli/internal/adapter/csharp/metadata"
	"github.com/cbomkit/cbomkit-coverage-cli/internal/coverage"
)

// Adapter reads ECMA-335 metadata directly, so inspection needs no .NET SDK.
// Coordinates name a NuGet package, such as Microsoft.NETCore.App.Ref for the BCL.
type Adapter struct {
	Client *http.Client
}

var _ adapter.Adapter = Adapter{}

var identity = adapter.Identity{Language: "csharp", Adapter: "csharp", Version: "1", Separator: ".", SameRelease: sameRelease}
var packagePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.\-]*$`)
var versionPattern = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){1,3}(?:-[0-9A-Za-z.\-]+)?$`)

func sameRelease(requested, actual string) bool {
	return strings.EqualFold(requested, actual) || adapter.NumericRelease(requested, actual)
}

func (a Adapter) Inventory(ctx context.Context, request adapter.Request) (coverage.Inventory, error) {
	if request.Language != "csharp" || request.Library.Adapter != "csharp" {
		return coverage.Inventory{}, fmt.Errorf("C# adapter requires language and adapter csharp")
	}
	if !versionPattern.MatchString(request.Version) {
		return coverage.Inventory{}, fmt.Errorf("expected a NuGet package version such as 9.0.0, got %q", request.Version)
	}
	metadataArtifact := request.Library.Artifact
	if metadataArtifact == nil {
		return coverage.Inventory{}, fmt.Errorf("library artifact metadata is unavailable; declare artifact {ecosystem: nuget, coordinates: <package id>} in the profile")
	}
	if metadataArtifact.Ecosystem != "nuget" {
		return coverage.Inventory{}, fmt.Errorf("C# adapter requires artifact ecosystem nuget")
	}
	if !packagePattern.MatchString(metadataArtifact.Coordinates) {
		return coverage.Inventory{}, fmt.Errorf("invalid NuGet package ID %q", metadataArtifact.Coordinates)
	}
	if request.InventoryPath != "" && request.ArtifactPath == "" {
		return coverage.Inventory{}, fmt.Errorf("--inventory requires the original --artifact for checksum verification")
	}
	primary, err := a.resolve(ctx, request, metadataArtifact.Coordinates, request.Version, request.ArtifactPath)
	if err != nil {
		return coverage.Inventory{}, err
	}
	digest, err := coverage.FileSHA256(primary)
	if err != nil {
		return coverage.Inventory{}, err
	}

	var inventory coverage.Inventory
	for _, dependency := range metadataArtifact.Dependencies {
		id, version, ok := strings.Cut(dependency, "@")
		if !ok || !packagePattern.MatchString(id) || !versionPattern.MatchString(version) {
			return coverage.Inventory{}, fmt.Errorf("NuGet dependency %q must be PackageId@version", dependency)
		}
	}
	if request.InventoryPath != "" {
		if _, err := coverage.Load(request.InventoryPath, "api-inventory", &inventory); err != nil {
			return coverage.Inventory{}, err
		}

		// Framework and dependency packages change visible members, so reuse requires both.
		framework, dependencies, ok := parseInputs(inventory.Runtime.Name)
		if !ok || metadataArtifact.Framework != "" && framework != metadataArtifact.Framework || dependencies != strings.Join(sortedDependencies(metadataArtifact), ",") {
			return coverage.Inventory{}, fmt.Errorf("inventory inputs %q differ from the profile's framework %q and dependencies %v", inventory.Runtime.Name, metadataArtifact.Framework, sortedDependencies(metadataArtifact))
		}
	} else {
		dependencies := []string{}
		for _, dependency := range metadataArtifact.Dependencies {
			id, version, _ := strings.Cut(dependency, "@")
			file, err := a.resolve(ctx, request, id, version, "")
			if err != nil {
				return coverage.Inventory{}, err
			}
			dependencies = append(dependencies, file)
		}
		inventory, err = inspect(primary, dependencies, metadataArtifact.Framework, request)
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

func (a Adapter) resolve(ctx context.Context, request adapter.Request, id, version, local string) (string, error) {
	if local != "" {
		return adapter.LocalArtifact(local, false)
	}
	lower := strings.ToLower(id)
	destination, err := adapter.CachePath(request.CacheDirectory, "nuget", lower, strings.ToLower(version), lower+"."+strings.ToLower(version)+".nupkg")
	if err != nil {
		return "", err
	}
	url := "https://api.nuget.org/v3-flatcontainer/" + lower + "/" + strings.ToLower(version) + "/" + lower + "." + strings.ToLower(version) + ".nupkg"
	return destination, adapter.Fetch(ctx, a.Client, url, destination, func(file string) error {
		archive, err := zip.OpenReader(file)
		if err != nil {
			return err
		}
		defer archive.Close()
		_, err = readNuspec(&archive.Reader)
		return err
	})
}

type nuspec struct {
	ID      string `xml:"metadata>id"`
	Version string `xml:"metadata>version"`
}

func readNuspec(archive *zip.Reader) (nuspec, error) {
	for _, file := range archive.File {
		if !strings.Contains(file.Name, "/") && strings.HasSuffix(strings.ToLower(file.Name), ".nuspec") {
			reader, err := file.Open()
			if err != nil {
				return nuspec{}, err
			}
			defer reader.Close()
			var document nuspec
			decoder := xml.NewDecoder(io.LimitReader(reader, 1<<20))
			if err := decoder.Decode(&document); err != nil {
				return nuspec{}, fmt.Errorf("invalid nuspec: %w", err)
			}
			if document.ID == "" || document.Version == "" {
				return nuspec{}, fmt.Errorf("nuspec lacks package id or version")
			}
			return document, nil
		}
	}
	return nuspec{}, fmt.Errorf("NuGet package has no .nuspec")
}

// framework is a parsed target framework folder such as net8.0 or netstandard2.1.
type framework struct {
	name    string
	family  int
	version []int
}

func parseFramework(name string) (framework, bool) {
	family, rest := 0, ""
	switch {
	case strings.HasPrefix(name, "netstandard"):
		family, rest = 1, strings.TrimPrefix(name, "netstandard")
	case strings.HasPrefix(name, "netcoreapp"):
		family, rest = 2, strings.TrimPrefix(name, "netcoreapp")
	case strings.HasPrefix(name, "net") && strings.Contains(name, "."):
		family, rest = 2, strings.TrimPrefix(name, "net")
		if index := strings.IndexByte(rest, '-'); index >= 0 {
			return framework{}, false
		}
	default:
		return framework{}, false
	}
	version := []int{}
	for _, part := range strings.Split(rest, ".") {
		value, err := strconv.Atoi(part)
		if err != nil {
			return framework{}, false
		}
		version = append(version, value)
	}
	return framework{name: name, family: family, version: version}, true
}

func (f framework) less(other framework) bool {
	if f.family != other.family {
		return f.family < other.family
	}
	for index := 0; index < len(f.version) && index < len(other.version); index++ {
		if f.version[index] != other.version[index] {
			return f.version[index] < other.version[index]
		}
	}
	return len(f.version) < len(other.version)
}

// assemblies selects reference assemblies, else library assemblies, of one framework.
// The newest modern .NET framework is preferred, then the newest .NET Standard.
func assemblies(archive *zip.Reader, requested string) (string, []*zip.File, error) {
	for _, folder := range []string{"ref", "lib"} {
		groups := map[string][]*zip.File{}
		for _, file := range archive.File {
			parts := strings.Split(file.Name, "/")
			if len(parts) == 3 && parts[0] == folder && strings.HasSuffix(strings.ToLower(parts[2]), ".dll") {
				groups[parts[1]] = append(groups[parts[1]], file)
			}
		}
		if len(groups) == 0 {
			continue
		}
		if requested != "" {
			if files, ok := groups[requested]; ok {
				return requested, files, nil
			}
			continue
		}
		var best *framework
		for name := range groups {
			parsed, ok := parseFramework(name)
			if ok && (best == nil || best.less(parsed)) {
				candidate := parsed
				best = &candidate
			}
		}
		if best != nil {
			return best.name, groups[best.name], nil
		}
	}
	if requested != "" {
		return "", nil, fmt.Errorf("NuGet package has no assemblies for target framework %s", requested)
	}
	return "", nil, fmt.Errorf("NuGet package has no ref/ or lib/ assemblies for a .NET or .NET Standard framework")
}

// maxAssembly bounds one assembly read into memory; real assemblies are a few MiB.
const maxAssembly = 256 << 20

func readAssemblies(file string, requested string) (nuspec, string, []*metadata.Assembly, error) {
	archive, err := zip.OpenReader(file)
	if err != nil {
		return nuspec{}, "", nil, err
	}
	defer archive.Close()
	document, err := readNuspec(&archive.Reader)
	if err != nil {
		return nuspec{}, "", nil, err
	}
	chosen, files, err := assemblies(&archive.Reader, requested)
	if err != nil {
		return nuspec{}, "", nil, fmt.Errorf("%s: %w", document.ID, err)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	result := []*metadata.Assembly{}
	for _, entry := range files {
		if entry.UncompressedSize64 > maxAssembly {
			return nuspec{}, "", nil, fmt.Errorf("assembly %s is too large", entry.Name)
		}
		reader, err := entry.Open()
		if err != nil {
			return nuspec{}, "", nil, err
		}
		data, err := io.ReadAll(io.LimitReader(reader, maxAssembly+1))
		reader.Close()
		if err != nil {
			return nuspec{}, "", nil, err
		}
		if len(data) > maxAssembly {
			return nuspec{}, "", nil, fmt.Errorf("assembly %s is too large", entry.Name)
		}
		assembly, err := metadata.Read(bytes.NewReader(data), int64(len(data)))
		if err == metadata.ErrNotDotNet {
			continue
		}
		if err != nil {
			return nuspec{}, "", nil, fmt.Errorf("%s: %w", entry.Name, err)
		}
		result = append(result, assembly)
	}
	return document, chosen, result, nil
}

func inspect(primary string, dependencies []string, requested string, request adapter.Request) (coverage.Inventory, error) {
	document, chosen, assembliesRead, err := readAssemblies(primary, requested)
	if err != nil {
		return coverage.Inventory{}, err
	}
	if !strings.EqualFold(document.ID, request.Library.Artifact.Coordinates) {
		return coverage.Inventory{}, fmt.Errorf("NuGet package %q differs from the declared package %q", document.ID, request.Library.Artifact.Coordinates)
	}
	if request.Log != nil {
		fmt.Fprintf(request.Log, "Inspecting %d assemblies of %s %s for %s\n", len(assembliesRead), document.ID, document.Version, chosen)
	}

	// Dependency assemblies supply ancestry for inherited members but are not inventoried.
	support := []*metadata.Assembly{}
	for _, dependency := range dependencies {
		_, _, loaded, err := readAssemblies(dependency, "")
		if err != nil {
			return coverage.Inventory{}, err
		}
		support = append(support, loaded...)
	}
	builder := newBuilder(assembliesRead, support)
	inventory := builder.build(request.Namespaces)

	// A misspelled or absent namespace must fail rather than shrink the denominator.
	for _, scope := range request.Namespaces {
		found := false
		for _, entry := range inventory.Types {
			found = found || coverage.MatchesNamespace(entry.Namespace, scope, ".")
		}
		if !found {
			return coverage.Inventory{}, fmt.Errorf("no public type of %s %s matches requested namespace %q", document.ID, document.Version, scope.Name)
		}
	}
	inventory.SchemaVersion, inventory.Language = 1, "csharp"
	inventory.Library = coverage.InventoryLibrary{ID: request.Library.ID, Version: document.Version}
	inventory.Adapter = coverage.Producer{Name: "csharp", Version: "1"}
	inventory.Runtime = coverage.Producer{Name: runtimeName(chosen, request.Library.Artifact), Version: strings.TrimPrefix(runtime.Version(), "go")}
	inventory.ArtifactVersion = document.Version
	inventory.NamespaceSeparator = "."
	inventory.Namespaces = []coverage.Namespace{}
	for _, scope := range request.Namespaces {
		inventory.Namespaces = append(inventory.Namespaces, coverage.Namespace{Name: scope.Name, Recursive: scope.Recursive})
	}
	if len(inventory.Namespaces) == 0 {
		return coverage.Inventory{}, fmt.Errorf("C# inventory needs at least one namespace")
	}
	return inventory, nil
}

const readerName = "ecma335-reader"

// runtimeName records the inspection inputs that change visible members, so a saved
// inventory can only be reused with the same target framework and dependency packages.
func runtimeName(framework string, artifact *coverage.Artifact) string {
	name := readerName + " " + framework
	if dependencies := sortedDependencies(artifact); len(dependencies) > 0 {
		name += " deps=" + strings.Join(dependencies, ",")
	}
	return name
}

func parseInputs(name string) (string, string, bool) {
	rest, ok := strings.CutPrefix(name, readerName+" ")
	if !ok {
		return "", "", false
	}
	framework, dependencies, _ := strings.Cut(rest, " deps=")
	return framework, dependencies, framework != ""
}

func sortedDependencies(artifact *coverage.Artifact) []string {
	values := []string{}
	if artifact != nil {
		for _, dependency := range artifact.Dependencies {
			values = append(values, strings.ToLower(dependency))
		}
	}
	sort.Strings(values)
	return values
}
