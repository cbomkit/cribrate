package csharp

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cbomkit/cbomkit-coverage-cli/internal/adapter"
	"github.com/cbomkit/cbomkit-coverage-cli/internal/adapter/csharp/metadata"
	"github.com/cbomkit/cbomkit-coverage-cli/internal/coverage"
)

const (
	public, nestedPublic, abstract, sealed, iface = 0x1, 0x2, 0x80, 0x100, 0x20
	publicMethod, static, special                 = 0x6, 0x10, 0x800
)

func fixtureAssemblies() []*metadata.Assembly {
	method := func(name string, flags uint16, result string, parameters ...metadata.ParamDef) metadata.MethodDef {
		return metadata.MethodDef{Name: name, Flags: flags, ReturnType: result, Parameters: parameters}
	}
	parameter := func(name, kind string) metadata.ParamDef { return metadata.ParamDef{Name: name, Type: kind} }
	return []*metadata.Assembly{{Name: "Crypto", Version: "1.0.0.0", Types: []metadata.TypeDef{
		{Namespace: "Crypto", Name: "Algorithm", FullName: "Crypto.Algorithm", Flags: public | abstract, Extends: "System.Object", Methods: []metadata.MethodDef{
			method(".ctor", 0x4|special, "System.Void"),
			method("set_Mode", publicMethod|special, "System.Void", parameter("value", "Crypto.Mode")),
			method("Create", publicMethod|static, "Crypto.Algorithm"),
		}},
		{Namespace: "Crypto", Name: "Aes", FullName: "Crypto.Aes", Flags: public, Extends: "Crypto.Algorithm", Interfaces: []string{"System.IDisposable"}, Methods: []metadata.MethodDef{
			method(".ctor", publicMethod|special, "System.Void", metadata.ParamDef{Name: "key", Type: "System.Byte[]"}, metadata.ParamDef{Name: "size", Type: "System.Int32", Optional: true}),
			method(".cctor", 0x16|special, "System.Void"),
			method("Encrypt", publicMethod, "System.Byte[]", metadata.ParamDef{Name: "data", Type: "System.Byte[]", ParamArray: true}),
			method("System.IDisposable.Dispose", 0x1, "System.Void"),
			method("hidden", 0x1, "System.Void"),
			method("add_Changed", publicMethod|special, "System.Void"),
		}},
		{Namespace: "Crypto", Name: "Helpers", FullName: "Crypto.Helpers", Flags: public | abstract | sealed, Extends: "System.Object", Methods: []metadata.MethodDef{
			method(".ctor", publicMethod|special, "System.Void"),
			method("Hash", publicMethod|static, "System.Byte[]", parameter("data", "System.ReadOnlySpan`1")),
		}},
		{Namespace: "Crypto", Name: "Mode", FullName: "Crypto.Mode", Flags: public | sealed, Extends: "System.Enum"},
		{Namespace: "Crypto", Name: "IKey", FullName: "Crypto.IKey", Flags: public | iface | abstract, Methods: []metadata.MethodDef{method("Export", publicMethod|0x400, "System.Byte[]")}},
		{Namespace: "Crypto", Name: "Internal", FullName: "Crypto.Internal", Flags: 0, Extends: "System.Object"},
		{Namespace: "Crypto", Name: "Nested", FullName: "Crypto.Internal+Nested", Enclosing: "Crypto.Internal", Flags: nestedPublic, Extends: "System.Object"},
		{Namespace: "Crypto", Name: "Callback", FullName: "Crypto.Callback", Flags: public | sealed, Extends: "System.MulticastDelegate"},
		{Namespace: "Other", Name: "Outside", FullName: "Other.Outside", Flags: public, Extends: "System.Object"},
	}}}
}

func find(inventory coverage.Inventory, owner, name string) []coverage.Member {
	result := []coverage.Member{}
	for _, member := range inventory.Members {
		if member.Owner == owner && member.Name == name {
			result = append(result, member)
		}
	}
	return result
}

func TestBuilderVisibilityAndInheritance(t *testing.T) {
	inventory := newBuilder(fixtureAssemblies(), nil).build([]coverage.Namespace{{Name: "Crypto"}})
	names := []string{}
	for _, entry := range inventory.Types {
		names = append(names, entry.Name)
	}
	if !slices.Equal(names, []string{"Crypto.Aes", "Crypto.Algorithm", "Crypto.Helpers", "Crypto.IKey", "Crypto.Mode"}) {
		t.Fatalf("visible types: %v", names)
	}

	// Constructors keep names and optionality; params arrays become variadic.
	constructors := find(inventory, "Crypto.Aes", "<init>")
	if len(constructors) != 1 || constructors[0].ParameterDetails[1].Name != "size" || !constructors[0].ParameterDetails[1].Optional {
		t.Fatalf("constructor: %+v", constructors)
	}
	if encrypt := find(inventory, "Crypto.Aes", "Encrypt"); len(encrypt) != 1 || !encrypt[0].Variadic {
		t.Fatalf("params array: %+v", encrypt)
	}

	// Instance members are inherited; statics stay on their declaring type.
	if setter := find(inventory, "Crypto.Aes", "set_Mode"); len(setter) != 1 || setter[0].DeclaredBy != "Crypto.Algorithm" {
		t.Fatalf("inherited setter: %+v", setter)
	}
	if len(find(inventory, "Crypto.Aes", "Create")) != 0 || len(find(inventory, "Crypto.Algorithm", "Create")) != 1 {
		t.Fatal("static factory must remain on its declaring type")
	}
	for _, absent := range []string{".cctor", "System.IDisposable.Dispose", "hidden", "add_Changed"} {
		if len(find(inventory, "Crypto.Aes", absent)) != 0 {
			t.Fatalf("%s should be omitted", absent)
		}
	}

	// Abstract constructors are excluded; static classes have none.
	if len(find(inventory, "Crypto.Algorithm", "<init>")) != 0 {
		t.Fatal("non-public constructor exposed")
	}
	if len(find(inventory, "Crypto.Helpers", "<init>")) != 0 {
		t.Fatal("static class constructor exposed")
	}
	if !slices.Contains(inventory.Hierarchy["Crypto.Aes"], "System.IDisposable") || inventory.Hierarchy["System.Byte[]"][0] != "System.Array" {
		t.Fatalf("hierarchy: %v", inventory.Hierarchy)
	}
}

func TestFrameworkSelection(t *testing.T) {
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for _, name := range []string{"pkg.nuspec", "lib/netstandard2.0/A.dll", "lib/net8.0/A.dll", "lib/net10.0/A.dll", "lib/net48/A.dll", "lib/net8.0-windows7.0/A.dll"} {
		if _, err := writer.Create(name); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(buffer.Bytes()), int64(buffer.Len()))
	if err != nil {
		t.Fatal(err)
	}
	chosen, _, err := assemblies(archive, "")
	if err != nil || chosen != "net10.0" {
		t.Fatalf("chose %q: %v", chosen, err)
	}
	if chosen, _, err := assemblies(archive, "netstandard2.0"); err != nil || chosen != "netstandard2.0" {
		t.Fatalf("explicit framework %q: %v", chosen, err)
	}
	if _, _, err := assemblies(archive, "net6.0"); err == nil {
		t.Fatal("absent framework accepted")
	}
}

func TestReferencePack(t *testing.T) {
	// CBOMKIT_TEST_NUGET names a NuGet package such as microsoft.netcore.app.ref.9.0.0.nupkg.
	path := os.Getenv("CBOMKIT_TEST_NUGET")
	if path == "" {
		t.Skip("CBOMKIT_TEST_NUGET is unset")
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, _ := file.Stat()
	archive, err := zip.NewReader(file, info.Size())
	if err != nil {
		t.Fatal(err)
	}
	document, err := readNuspec(archive)
	if err != nil {
		t.Fatal(err)
	}
	request := adapter.Request{Library: coverage.Library{ID: "dotnet", Adapter: "csharp", Artifact: &coverage.Artifact{Ecosystem: "nuget", Coordinates: document.ID}}, Language: "csharp", Version: document.Version, ArtifactPath: path, Namespaces: []coverage.Namespace{{Name: "System.Security.Cryptography", Recursive: true}}}
	inventory, err := (Adapter{}).Inventory(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(document.ID, "Microsoft.NETCore.App.Ref") {
		return
	}
	if create := find(inventory, "System.Security.Cryptography.Aes", "Create"); len(create) == 0 || !create[0].Static {
		t.Fatalf("Aes.Create: %+v", create)
	}
	if setter := find(inventory, "System.Security.Cryptography.AesGcm", "<init>"); len(setter) == 0 {
		t.Fatal("AesGcm constructors missing")
	}

	// Saved inventories are reusable against the same package bytes and inspection inputs.
	saved := filepath.Join(t.TempDir(), "inventory.json")
	if err := coverage.WriteJSON(saved, inventory); err != nil {
		t.Fatal(err)
	}
	request.InventoryPath = saved
	if _, err := (Adapter{}).Inventory(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	other := request
	other.Library.Artifact = &coverage.Artifact{Ecosystem: "nuget", Coordinates: document.ID, Framework: "netstandard2.0"}
	if _, err := (Adapter{}).Inventory(context.Background(), other); err == nil || !strings.Contains(err.Error(), "framework") {
		t.Fatalf("inventory reused for another framework: %v", err)
	}
	other.Library.Artifact = &coverage.Artifact{Ecosystem: "nuget", Coordinates: document.ID, Dependencies: []string{"Other@1.0.0"}}
	if _, err := (Adapter{}).Inventory(context.Background(), other); err == nil || !strings.Contains(err.Error(), "dependencies") {
		t.Fatalf("inventory reused with other dependencies: %v", err)
	}

	// The package identity and requested namespaces must match the artifact.
	fresh := request
	fresh.InventoryPath = ""
	fresh.Library.Artifact = &coverage.Artifact{Ecosystem: "nuget", Coordinates: "Different.Package"}
	if _, err := (Adapter{}).Inventory(context.Background(), fresh); err == nil || !strings.Contains(err.Error(), "differs from the declared package") {
		t.Fatalf("package identity not checked: %v", err)
	}
	fresh.Library.Artifact = &coverage.Artifact{Ecosystem: "nuget", Coordinates: document.ID}
	fresh.Namespaces = []coverage.Namespace{{Name: "System.Security.Cryptogrphy"}}
	if _, err := (Adapter{}).Inventory(context.Background(), fresh); err == nil || !strings.Contains(err.Error(), "matches requested namespace") {
		t.Fatalf("absent namespace accepted: %v", err)
	}
}

func TestRuntimeNameRoundTrip(t *testing.T) {
	name := runtimeName("net8.0", &coverage.Artifact{Dependencies: []string{"MimeKit@4.8.0", "A@1.0.0"}})
	framework, dependencies, ok := parseInputs(name)
	if !ok || framework != "net8.0" || dependencies != "a@1.0.0,mimekit@4.8.0" {
		t.Fatalf("%q -> %q %q %v", name, framework, dependencies, ok)
	}
	if _, _, ok := parseInputs("other-reader net8.0"); ok {
		t.Fatal("foreign runtime accepted")
	}
}
