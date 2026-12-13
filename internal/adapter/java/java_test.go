package java

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cbomkit/cribrate/internal/adapter"
	"github.com/cbomkit/cribrate/internal/coverage"
)

func jdkTool(t *testing.T, name string) string {
	t.Helper()
	if home := os.Getenv("JAVA_HOME"); home != "" {
		file := filepath.Join(home, "bin", name)
		if _, err := os.Stat(file); err != nil {
			t.Skipf("JDK tools required: %v", err)
		}
		return file
	}
	file, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("JDK tools required: %v", err)
	}
	return file
}

func TestLiveInventoryAndCache(t *testing.T) {
	// Build a fixture with platform-module types and an initializer that must stay dormant.
	javac, jar := jdkTool(t, "javac"), jdkTool(t, "jar")
	_ = jdkTool(t, "java")
	root := t.TempDir()
	sourceFile := filepath.Join(root, "PublicApi.java")
	content := `package example;
public class PublicApi {
    static { if (Boolean.parseBoolean("true")) throw new IllegalStateException("Initializer ran"); }
    public java.sql.Connection connection() { return null; }
    static class Hidden { public static class Nested {} }
}`
	if err := os.WriteFile(sourceFile, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	manifestFile := filepath.Join(root, "manifest.mf")
	if err := os.WriteFile(manifestFile, []byte("Manifest-Version: 1.0\nImplementation-Version: 1.0\n\n"), 0600); err != nil {
		t.Fatal(err)
	}
	classes := filepath.Join(root, "classes")
	artifact := filepath.Join(root, "fixture.jar")
	for _, command := range []*exec.Cmd{exec.Command(javac, "-d", classes, sourceFile), exec.Command(jar, "--create", "--file", artifact, "--manifest", manifestFile, "-C", classes, ".")} {
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, output)
		}
	}

	// Inspect live metadata and validate the ecosystem-neutral document it produces.
	request := adapter.Request{Library: coverage.Library{ID: "example", Adapter: "java"}, Language: "java", Version: "1.0", ArtifactPath: artifact, Namespaces: []coverage.Namespace{{Name: "example", Recursive: true}}, Log: &bytes.Buffer{}}
	inventory, err := (Adapter{}).Inventory(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if len(inventory.Types) != 1 || inventory.Types[0].Name != "example.PublicApi" || inventory.Types[0].Namespace != "example" {
		t.Fatalf("inaccessible nested class was exposed: %+v", inventory.Types)
	}
	connection := false
	for _, member := range inventory.Members {
		connection = connection || member.Name == "connection" && member.ReturnType == "java.sql.Connection"
	}
	if !connection {
		t.Fatal("platform-module return type was not inventoried")
	}

	// Cached metadata must work with Java unavailable and must retain exact provenance.
	request.InventoryPath = filepath.Join(root, "inventory.json")
	if err := coverage.WriteJSON(request.InventoryPath, inventory); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JAVA_HOME", filepath.Join(root, "no-java"))
	reused, err := (Adapter{}).Inventory(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(inventory, reused) {
		t.Fatal("cache reuse changed the inventory")
	}
}

func TestLegacyInventoryImport(t *testing.T) {
	// Import the old checksum-bound Java cache while keeping the core on the v1 contract.
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "api-inventory.json"))
	if err != nil {
		t.Fatal(err)
	}
	var inventory coverage.Inventory
	if err := json.Unmarshal(data, &inventory); err != nil {
		t.Fatal(err)
	}
	legacy := map[string]any{"artifactVersion": inventory.ArtifactVersion, "artifactSha256": inventory.ArtifactSHA256, "javaVersion": "21", "classes": inventory.Symbols, "hierarchy": inventory.Hierarchy, "members": inventory.Members, "types": inventory.Types, "inventoryPrefixes": []string{"example."}}
	for index := range inventory.Types {
		inventory.Types[index].Namespace = ""
	}
	legacy["types"] = inventory.Types
	raw, _ := json.Marshal(legacy)
	request := adapter.Request{Library: coverage.Library{ID: "example", Adapter: "java"}, Version: "1.81", Namespaces: []coverage.Namespace{{Name: "example", Recursive: true}}}
	converted, err := normalizeLegacy(raw, request, inventory.ArtifactSHA256, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := coverage.Validate(converted, "api-inventory"); err != nil {
		t.Fatal(err)
	}
	if _, err := normalizeLegacy(raw, request, strings.Repeat("0", 64), true); err == nil {
		t.Fatal("mismatched old inventory was imported")
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func TestRuntimeInventory(t *testing.T) {
	// The running JDK is the artifact; its feature release names the version.
	java := jdkTool(t, "java")
	output, err := exec.Command(java, "-XshowSettings:properties", "-version").CombinedOutput()
	if err != nil {
		t.Skip(err)
	}
	feature, home := "", ""
	for _, line := range strings.Split(string(output), "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "java.specification.version = "); ok {
			feature = value
		}
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "java.home = "); ok {
			home = value
		}
	}
	if _, err := os.Stat(filepath.Join(home, "release")); err != nil {
		t.Skipf("JDK release file unavailable: %v", err)
	}
	request := adapter.Request{Library: coverage.Library{ID: "jca", Adapter: "java", Artifact: &coverage.Artifact{Ecosystem: "jdk", Coordinates: "java.base"}}, Language: "java", Version: feature, ArtifactPath: home, Namespaces: []coverage.Namespace{{Name: "javax.crypto", Recursive: false}}, Log: &bytes.Buffer{}}
	inventory, err := (Adapter{}).Inventory(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	cipher := false
	for _, member := range inventory.Members {
		cipher = cipher || member.Owner == "javax.crypto.Cipher" && member.Name == "getInstance" && member.Static
	}
	if !cipher {
		t.Fatal("Cipher.getInstance was not inventoried")
	}
	request.Version = "1"
	if _, err := (Adapter{}).Inventory(context.Background(), request); err == nil || !strings.Contains(err.Error(), "set JAVA_HOME_1") {
		t.Fatalf("mismatched JDK release accepted or unexplained: %v", err)
	}
}

func TestRuntimeHome(t *testing.T) {
	// A release-specific JDK wins over JAVA_HOME, so one check measures several releases.
	env := map[string]string{"JAVA_HOME": "/jdk/default", "JAVA_HOME_17": "/jdk/17", "JAVA_HOME_25_X64": "/jdk/25"}
	getenv := func(name string) string { return env[name] }
	for version, want := range map[string]string{"17": "/jdk/17", "17.0.2": "/jdk/17", "25": "/jdk/25", "21": "/jdk/default", "../x": "/jdk/default"} {
		if got := runtimeHome(version, getenv); got != want {
			t.Errorf("runtimeHome(%q) = %q, want %q", version, got, want)
		}
	}
}

func TestDependencyCoordinates(t *testing.T) {
	request := adapter.Request{Library: coverage.Library{Artifact: &coverage.Artifact{Ecosystem: "maven", Coordinates: "org.example:crypto", Dependencies: []string{"org.example:core"}}}, CacheDirectory: t.TempDir()}
	if _, err := (Adapter{}).dependencies(context.Background(), request); err == nil || !strings.Contains(err.Error(), "groupId:artifactId@version") {
		t.Fatalf("dependency without version accepted: %v", err)
	}
	request.Library.Artifact.Dependencies = []string{"../escape:core@1.0"}
	if _, err := (Adapter{}).dependencies(context.Background(), request); err == nil {
		t.Fatal("path traversal accepted")
	}
}

func (transport roundTrip) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestDownloadFailuresDoNotPublishCache(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusOK} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			cache := t.TempDir()
			client := &http.Client{Transport: roundTrip(func(request *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: status, Status: http.StatusText(status), Body: io.NopCloser(strings.NewReader("incomplete JAR"))}, nil
			})}
			_, err := (Adapter{Client: client}).resolveArtifact(context.Background(), adapter.Request{Library: coverage.Library{Artifact: &coverage.Artifact{Ecosystem: "maven", Coordinates: "org.example:crypto"}}, Version: "1.81", CacheDirectory: cache})
			if err == nil {
				t.Fatal("bad download succeeded")
			}
			_ = filepath.WalkDir(cache, func(path string, entry os.DirEntry, walkErr error) error {
				if walkErr != nil {
					t.Fatal(walkErr)
				}
				if !entry.IsDir() {
					t.Errorf("failed download left %s", path)
				}
				return nil
			})
		})
	}
}
