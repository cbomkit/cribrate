// Package java inventories public JAR APIs through an embedded standard-JDK helper.
package java

import (
	"archive/zip"
	"bytes"
	"context"
	_ "embed"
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

	"github.com/cbomkit/cbomkit-coverage-cli/internal/adapter"
	"github.com/cbomkit/cbomkit-coverage-cli/internal/coverage"
)

//go:embed LibraryApiInventory.java
var source []byte

type Adapter struct {
	// Client can be supplied by an embedding application; the default has a timeout.
	Client *http.Client
}

var _ adapter.Adapter = Adapter{}
var coordinatesPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*:[A-Za-z0-9][A-Za-z0-9_.-]*$`)

func (a Adapter) Inventory(ctx context.Context, request adapter.Request) (coverage.Inventory, error) {
	// Resolve the artifact first so cached inventories can be verified against exact bytes.
	if request.Language != "java" || request.Library.Adapter != "java" {
		return coverage.Inventory{}, fmt.Errorf("Java adapter requires language and adapter java")
	}
	if _, err := coverage.NormalizeVersion(request.Version); err != nil {
		return coverage.Inventory{}, err
	}
	if request.InventoryPath != "" && request.ArtifactPath == "" {
		return coverage.Inventory{}, fmt.Errorf("--inventory requires the original --jar for checksum verification")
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
		data, err = inspect(ctx, artifact, request)
	}
	if err != nil {
		return coverage.Inventory{}, err
	}
	var header struct {
		SchemaVersion *int `json:"schemaVersion"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return coverage.Inventory{}, err
	}
	if header.SchemaVersion == nil {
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
	if err := verifyInventory(inventory, request, digest); err != nil {
		return coverage.Inventory{}, err
	}
	return inventory, nil
}

func (a Adapter) resolveArtifact(ctx context.Context, request adapter.Request) (string, error) {
	if request.ArtifactPath != "" {
		absolute, err := filepath.Abs(request.ArtifactPath)
		if err != nil {
			return "", err
		}
		info, err := os.Stat(absolute)
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("artifact must be a regular file")
		}
		return absolute, nil
	}

	// Maven coordinates and the numeric version identify both the URL and cache path.
	metadata := request.Library.Artifact
	if metadata == nil {
		return "", fmt.Errorf("library artifact metadata is unavailable; supply --jar or artifact metadata during export")
	}
	if metadata.Ecosystem != "maven" {
		return "", fmt.Errorf("Java artifact download supports Maven Central; supply --jar for a local artifact")
	}
	if !coordinatesPattern.MatchString(metadata.Coordinates) {
		return "", fmt.Errorf("expected Maven coordinates groupId:artifactId")
	}
	parts := strings.Split(metadata.Coordinates, ":")
	group := strings.ReplaceAll(parts[0], ".", "/")
	// Reject path components that would escape the cache even if syntactically Maven-like.
	for _, component := range strings.Split(group, "/") {
		if component == "" || component == "." || component == ".." {
			return "", fmt.Errorf("invalid Maven group ID")
		}
	}
	fileName := parts[1] + "-" + request.Version + ".jar"
	artifact := filepath.Join(request.CacheDirectory, filepath.FromSlash(group), parts[1], request.Version, fileName)
	if _, err := os.Stat(artifact); err == nil {
		return artifact, nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	url := "https://repo.maven.apache.org/maven2/" + group + "/" + parts[1] + "/" + request.Version + "/" + fileName

	// Publish downloaded bytes only after the complete archive has been verified.
	client := a.Client
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	response, err := client.Do(httpRequest)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: %s", url, response.Status)
	}
	err = coverage.WriteAtomic(artifact, func(writer io.Writer) error {
		file := writer.(*os.File)
		if _, err := io.Copy(file, response.Body); err != nil {
			return err
		}
		jar, err := zip.OpenReader(file.Name())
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

func inspect(ctx context.Context, artifact string, request adapter.Request) ([]byte, error) {
	// Source-launch the embedded helper without any detector build or classpath.
	temporary, err := os.MkdirTemp("", "coverage-java-*")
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
	java := "java"
	if home := os.Getenv("JAVA_HOME"); home != "" {
		java = filepath.Join(home, "bin", "java")
	}
	command := exec.CommandContext(ctx, java, sourceFile, artifact, output, strings.Join(prefixes, ","))
	command.Stdout, command.Stderr = request.Log, request.Log
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("Java inventory failed (JDK 21+ required): %w", err)
	}
	return os.ReadFile(output)
}

func normalizeLegacy(data []byte, request adapter.Request, digest string, cached bool) ([]byte, error) {
	// The helper's raw reflection format is private to the adapter; old caches share it.
	var raw struct {
		ArtifactVersion   string              `json:"artifactVersion"`
		JavaVersion       string              `json:"javaVersion"`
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

func verifyInventory(inventory coverage.Inventory, request adapter.Request, digest string) error {
	// Bind reusable metadata to this request's ecosystem, library, version, bytes, and scope.
	if inventory.Language != "java" || inventory.Adapter.Name != "java" || inventory.Adapter.Version != "1" || inventory.NamespaceSeparator != "." {
		return fmt.Errorf("inventory was not produced by supported Java adapter v1")
	}
	if inventory.Library.ID != request.Library.ID {
		return fmt.Errorf("inventory library differs from requested library")
	}
	if inventory.ArtifactSHA256 != digest {
		return fmt.Errorf("inventory checksum does not match the supplied artifact")
	}
	requested, _ := coverage.NormalizeVersion(request.Version)
	for _, version := range []string{inventory.ArtifactVersion, inventory.Library.Version} {
		actual, err := coverage.NormalizeVersion(version)
		if err != nil {
			return err
		}
		if actual != requested {
			return fmt.Errorf("JAR manifest version differs from the requested version")
		}
	}
	for _, scope := range request.Namespaces {
		if !coverage.CoversNamespace(scope, inventory.Namespaces, ".") {
			return fmt.Errorf("inventory lacks a requested package; regenerate it without --inventory")
		}
	}
	return nil
}
