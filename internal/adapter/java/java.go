// Package java inventories public JAR APIs through an embedded standard-JDK helper.
package java

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/cbomkit/cribrate/internal/adapter"
	"github.com/cbomkit/cribrate/internal/coverage"
)

//go:embed LibraryApiInventory.java
var source []byte

type Adapter struct {
	// Client can be supplied by an embedding application; the default has a timeout.
	Client *http.Client
}

var _ adapter.Adapter = Adapter{}
var coordinatesPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*:[A-Za-z0-9][A-Za-z0-9_.-]*$`)
var modulesPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*(?:,[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*)*$`)

const centralRepository = "https://repo.maven.apache.org/maven2"

// identity versions the Java normalization; JDK inventories reuse the same contract.
var identity = adapter.Identity{Language: "java", Adapter: "java", Version: "1", Separator: ".", SameRelease: adapter.NumericRelease}

// runtimeIdentity accepts a JDK feature or update release prefix, so 21 matches 21.0.5.
var runtimeIdentity = adapter.Identity{Language: "java", Adapter: "java", Version: "1", Separator: ".", SameRelease: func(requested, actual string) bool {
	left, err := coverage.NormalizeVersion(requested)
	if err != nil {
		return false
	}
	right, err := coverage.NormalizeVersion(actual)
	return err == nil && (left == right || strings.HasPrefix(right, left+"."))
}}

func (a Adapter) Inventory(ctx context.Context, request adapter.Request) (coverage.Inventory, error) {
	// Resolve the artifact first so cached inventories can be verified against exact bytes.
	if request.Language != "java" || request.Library.Adapter != "java" {
		return coverage.Inventory{}, fmt.Errorf("Java adapter requires language and adapter java")
	}
	if _, err := coverage.NormalizeVersion(request.Version); err != nil {
		return coverage.Inventory{}, err
	}
	if metadata := request.Library.Artifact; metadata != nil && metadata.Ecosystem == "jdk" {
		return a.runtimeInventory(ctx, request)
	}
	if request.InventoryPath != "" && request.ArtifactPath == "" {
		return coverage.Inventory{}, fmt.Errorf("--inventory requires the original --artifact for checksum verification")
	}
	artifact, err := a.resolveArtifact(ctx, request)
	if err != nil {
		return coverage.Inventory{}, err
	}
	digest, err := coverage.FileSHA256(artifact)
	if err != nil {
		return coverage.Inventory{}, err
	}

	// Import the previous PoC format only inside this Java adapter, then validate v1.
	var data []byte
	if request.InventoryPath != "" {
		data, err = os.ReadFile(request.InventoryPath)
	} else {
		var classpath []string
		classpath, err = a.dependencies(ctx, request)
		if err == nil {
			data, err = inspect(ctx, artifact, classpath, request)
		}
	}
	if err != nil {
		return coverage.Inventory{}, err
	}
	return finish(data, request, digest, identity)
}

func finish(data []byte, request adapter.Request, digest string, identity adapter.Identity) (coverage.Inventory, error) {
	var header struct {
		SchemaVersion *int `json:"schemaVersion"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return coverage.Inventory{}, err
	}
	if header.SchemaVersion == nil {
		var err error
		data, err = normalizeLegacy(data, request, digest, request.InventoryPath != "")
		if err != nil {
			return coverage.Inventory{}, err
		}
	}
	if err := coverage.Validate(data, "api-inventory"); err != nil {
		return coverage.Inventory{}, err
	}
	var inventory coverage.Inventory
	if err := json.Unmarshal(data, &inventory); err != nil {
		return coverage.Inventory{}, err
	}
	if err := adapter.Verify(inventory, request, digest, identity); err != nil {
		return coverage.Inventory{}, err
	}
	return inventory, nil
}

// runtimeInventory inspects modules of the selected JDK, such as java.base for JCA.
// The requested version must equal the runtime's feature release, so --version 21
// measures a JDK 21 runtime; the digest identifies the runtime's module image.
func (a Adapter) runtimeInventory(ctx context.Context, request adapter.Request) (coverage.Inventory, error) {
	modules := request.Library.Artifact.Coordinates
	if !modulesPattern.MatchString(modules) {
		return coverage.Inventory{}, fmt.Errorf("JDK artifact coordinates must list module names separated by commas")
	}
	home := runtimeHome(request.Version, os.Getenv)
	if request.ArtifactPath != "" {
		home = request.ArtifactPath
	}
	var data []byte
	var err error
	if request.InventoryPath != "" {
		if home == "" {
			return coverage.Inventory{}, fmt.Errorf("--inventory for a JDK library requires --artifact or JAVA_HOME naming the inspected runtime")
		}
		data, err = os.ReadFile(request.InventoryPath)
	} else {
		data, err = inspectRuntime(ctx, home, modules, request)
	}
	if err != nil {
		return coverage.Inventory{}, err
	}
	if home == "" {
		var raw struct {
			JavaHome string `json:"javaHome"`
		}
		_ = json.Unmarshal(data, &raw)
		home = raw.JavaHome
	}
	var probe struct {
		ArtifactVersion string `json:"artifactVersion"`
	}
	if json.Unmarshal(data, &probe) == nil && probe.ArtifactVersion != "" && !runtimeIdentity.SameRelease(request.Version, probe.ArtifactVersion) {
		feature, _, _ := strings.Cut(request.Version, ".")
		return coverage.Inventory{}, fmt.Errorf("JDK %s at %s cannot measure release %s; set JAVA_HOME_%s to a JDK %s home", probe.ArtifactVersion, home, request.Version, feature, feature)
	}
	digest, err := runtimeDigest(home, modules)
	if err != nil {
		return coverage.Inventory{}, err
	}
	return finish(data, request, digest, runtimeIdentity)
}

// runtimeHome selects the JDK for a feature release, so one check can measure several:
// JAVA_HOME_<feature>, then JAVA_HOME_<feature>_<arch> as actions/setup-java exports
// it, then JAVA_HOME. The inventory's release check rejects a JDK of another release.
func runtimeHome(version string, getenv func(string) string) string {
	feature, _, _ := strings.Cut(version, ".")
	if featurePattern.MatchString(feature) {
		if home := getenv("JAVA_HOME_" + feature); home != "" {
			return home
		}
		for _, arch := range []string{"X64", "ARM64", "AARCH64"} {
			if home := getenv("JAVA_HOME_" + feature + "_" + arch); home != "" {
				return home
			}
		}
	}
	return getenv("JAVA_HOME")
}

var featurePattern = regexp.MustCompile(`^[1-9][0-9]*$`)

// runtimeDigest identifies the JDK release and selected modules without hashing the
// full module image: the release file and module list pin the inspected API.
func runtimeDigest(home, modules string) (string, error) {
	release, err := os.ReadFile(filepath.Join(home, "release"))
	if err != nil {
		return "", fmt.Errorf("JDK release metadata is unavailable at %s: %w", home, err)
	}
	digest := sha256.Sum256(append(append(release, 0), modules...))
	return hex.EncodeToString(digest[:]), nil
}

func inspectRuntime(ctx context.Context, home, modules string, request adapter.Request) ([]byte, error) {
	java := "java"
	if home != "" {
		java = filepath.Join(home, "bin", "java")
	}
	return run(ctx, java, "jrt:"+modules, nil, request)
}

func (a Adapter) resolveArtifact(ctx context.Context, request adapter.Request) (string, error) {
	if request.ArtifactPath != "" {
		return adapter.LocalArtifact(request.ArtifactPath, false)
	}
	metadata := request.Library.Artifact
	if metadata == nil {
		return "", fmt.Errorf("library artifact metadata is unavailable; supply --artifact or declare artifact in the profile")
	}
	if metadata.Ecosystem != "maven" {
		return "", fmt.Errorf("Java artifact download supports Maven repositories; supply --artifact for a local artifact")
	}
	return a.fetch(ctx, request, metadata.Repository, metadata.Coordinates, request.Version)
}

// fetch downloads one Maven JAR, publishing it only after verifying the archive.
func (a Adapter) fetch(ctx context.Context, request adapter.Request, repository, coordinates, version string) (string, error) {
	if !coordinatesPattern.MatchString(coordinates) {
		return "", fmt.Errorf("expected Maven coordinates groupId:artifactId, got %q", coordinates)
	}
	if _, err := coverage.NormalizeVersion(version); err != nil && !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`).MatchString(version) {
		return "", fmt.Errorf("invalid Maven version %q", version)
	}
	parts := strings.Split(coordinates, ":")
	group := strings.ReplaceAll(parts[0], ".", "/")
	fileName := parts[1] + "-" + version + ".jar"
	if repository == "" {
		repository = centralRepository
	}

	// Non-Central repositories get their own cache namespace so they cannot shadow Central.
	components := []string{group, parts[1], version, fileName}
	if repository != centralRepository {
		components = append([]string{"repositories", coverage.SHA256([]byte(strings.TrimSuffix(repository, "/")))[:16]}, components...)
	}
	artifact, err := adapter.CachePath(request.CacheDirectory, components...)
	if err != nil {
		return "", fmt.Errorf("invalid Maven group ID")
	}
	url := strings.TrimSuffix(repository, "/") + "/" + group + "/" + parts[1] + "/" + version + "/" + fileName
	err = adapter.Fetch(ctx, a.Client, url, artifact, func(path string) error {
		expected, err := a.checksum(ctx, url)
		if err != nil {
			return err
		}
		if expected != "" {
			actual, err := fileSHA1(path)
			if err != nil {
				return err
			}
			if actual != expected {
				return fmt.Errorf("downloaded %s has SHA-1 %s, repository declares %s", fileName, actual, expected)
			}
		}
		jar, err := zip.OpenReader(path)
		if err != nil {
			return err
		}
		defer jar.Close()
		for _, entry := range jar.File {
			if entry.Name == "META-INF/MANIFEST.MF" {
				return nil
			}
		}
		return fmt.Errorf("downloaded JAR has no META-INF/MANIFEST.MF")
	})
	return artifact, err
}

var sha1Pattern = regexp.MustCompile(`^[0-9a-f]{40}`)

// checksum reads the repository's .sha1 sidecar; repositories without one publish nothing.
func (a Adapter) checksum(ctx context.Context, url string) (string, error) {
	client := a.Client
	if client == nil {
		client = &http.Client{Timeout: time.Minute}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url+".sha1", nil)
	if err != nil {
		return "", err
	}
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return "", nil
	}
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s.sha1: %s", url, response.Status)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 1024))
	if err != nil {
		return "", err
	}
	digest := sha1Pattern.FindString(strings.ToLower(strings.TrimSpace(string(data))))
	if digest == "" {
		return "", fmt.Errorf("repository checksum %s.sha1 is malformed", url)
	}
	return digest, nil
}

func fileSHA1(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha1.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// dependencies resolves profile-declared JARs needed to load the inspected classes.
func (a Adapter) dependencies(ctx context.Context, request adapter.Request) ([]string, error) {
	metadata := request.Library.Artifact
	if metadata == nil {
		return nil, nil
	}
	paths := []string{}
	for _, dependency := range metadata.Dependencies {
		coordinates, version, ok := strings.Cut(dependency, "@")
		if !ok || version == "" {
			return nil, fmt.Errorf("Java dependency %q must be groupId:artifactId@version", dependency)
		}
		path, err := a.fetch(ctx, request, metadata.Repository, coordinates, version)
		if adapter.NotFound(err) && metadata.Repository != "" {
			path, err = a.fetch(ctx, request, "", coordinates, version)
		}
		if err != nil {
			return nil, err
		}
		paths = append(paths, path)
	}
	return paths, nil
}

func inspect(ctx context.Context, artifact string, classpath []string, request adapter.Request) ([]byte, error) {
	java := "java"
	if home := os.Getenv("JAVA_HOME"); home != "" {
		java = filepath.Join(home, "bin", "java")
	}
	return run(ctx, java, artifact, classpath, request)
}

func run(ctx context.Context, java, artifact string, classpath []string, request adapter.Request) ([]byte, error) {
	// Source-launch the embedded helper without any detector build or classpath.
	temporary, err := os.MkdirTemp("", "cribrate-java-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(temporary)
	sourceFile := filepath.Join(temporary, "LibraryApiInventory.java")
	output := filepath.Join(temporary, "inventory.json")
	if err := os.WriteFile(sourceFile, source, 0600); err != nil {
		return nil, err
	}
	prefixes := []string{}
	for _, scope := range request.Namespaces {
		if strings.Contains(scope.Name, ",") {
			return nil, fmt.Errorf("Java package name contains a comma")
		}
		prefixes = append(prefixes, scope.Name+".")
	}
	sort.Strings(prefixes)
	args := []string{sourceFile, artifact, output, strings.Join(prefixes, ",")}
	if len(classpath) > 0 {
		args = append(args, strings.Join(classpath, string(os.PathListSeparator)))
	}
	command := exec.CommandContext(ctx, java, args...)
	command.Stdout, command.Stderr = request.Log, request.Log
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("Java inventory failed (JDK 17+ required): %w", err)
	}
	return os.ReadFile(output)
}

func normalizeLegacy(data []byte, request adapter.Request, digest string, cached bool) ([]byte, error) {
	// The helper's raw reflection format is private to the adapter; old caches share it.
	var raw struct {
		ArtifactVersion   string              `json:"artifactVersion"`
		JavaVersion       string              `json:"javaVersion"`
		JavaHome          string              `json:"javaHome"`
		ArtifactSHA256    string              `json:"artifactSha256"`
		Classes           []string            `json:"classes"`
		Hierarchy         map[string][]string `json:"hierarchy"`
		Members           []coverage.Member   `json:"members"`
		Types             []coverage.Type     `json:"types"`
		InventoryPrefixes []string            `json:"inventoryPrefixes"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&raw); err != nil {
		return nil, err
	}
	if cached && raw.ArtifactSHA256 != digest {
		return nil, fmt.Errorf("inventory checksum does not match the supplied artifact")
	}
	if raw.JavaVersion == "" {
		raw.JavaVersion = "unknown"
	}
	if raw.ArtifactVersion == "" {
		// Downloads are addressed by version, so the repository path identifies the release.
		if request.ArtifactPath != "" || cached {
			return nil, fmt.Errorf("artifact has no Implementation-Version, Bundle-Version, or Maven pom.properties; the requested release cannot be verified for a local artifact")
		}
		raw.ArtifactVersion = request.Version
	}
	scopes := []coverage.Namespace{}
	seen := map[string]bool{}
	for _, prefix := range raw.InventoryPrefixes {
		if !strings.HasSuffix(prefix, ".") {
			return nil, fmt.Errorf("legacy inventory has invalid Java namespace prefix")
		}
		if seen[prefix] {
			continue
		}
		seen[prefix] = true
		scopes = append(scopes, coverage.Namespace{Name: strings.TrimSuffix(prefix, "."), Recursive: true})
	}
	for index := range raw.Types {
		raw.Types[index].Namespace = namespaceOf(raw.Types[index].Name)
	}
	inventory := coverage.Inventory{
		SchemaVersion: 1, Language: "java", Library: coverage.InventoryLibrary{ID: request.Library.ID, Version: raw.ArtifactVersion},
		Adapter: coverage.Producer{Name: "java", Version: "1"}, Runtime: coverage.Producer{Name: "java", Version: raw.JavaVersion},
		ArtifactVersion: raw.ArtifactVersion, ArtifactSHA256: digest, NamespaceSeparator: ".", Namespaces: scopes,
		UniversalTypes: []string{"java.lang.Object"},
		Symbols:        raw.Classes, Hierarchy: raw.Hierarchy, Types: raw.Types, Members: raw.Members,
	}
	return json.Marshal(inventory)
}

func namespaceOf(name string) string {
	if index := strings.LastIndex(name, "."); index >= 0 {
		return name[:index]
	}
	return ""
}
