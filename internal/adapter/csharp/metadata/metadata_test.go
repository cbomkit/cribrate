package metadata

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDecodeCompressedUint(t *testing.T) {
	cases := []struct {
		in   []byte
		want uint32
		n    int
	}{
		{[]byte{0x03}, 0x03, 1},
		{[]byte{0x7F}, 0x7F, 1},
		{[]byte{0x80, 0x80}, 0x80, 2},
		{[]byte{0xAE, 0x57}, 0x2E57, 2},
		{[]byte{0xBF, 0xFF}, 0x3FFF, 2},
		{[]byte{0xC0, 0x00, 0x40, 0x00}, 0x4000, 4},
		{[]byte{0xDF, 0xFF, 0xFF, 0xFF}, 0x1FFFFFFF, 4},
	}
	for _, c := range cases {
		got, n, err := decodeCompressedUint(c.in)
		if err != nil || got != c.want || n != c.n {
			t.Errorf("decodeCompressedUint(% x) = %#x, %d, %v; want %#x, %d", c.in, got, n, err, c.want, c.n)
		}
	}
	for _, bad := range [][]byte{nil, {0x80}, {0xC0, 0x00, 0x00}, {0xE0, 0, 0, 0}, {0xFF}} {
		if _, _, err := decodeCompressedUint(bad); err == nil {
			t.Errorf("decodeCompressedUint(% x) succeeded, want error", bad)
		}
	}
}

func TestDecodeCompressedInt(t *testing.T) {
	cases := []struct {
		in   []byte
		want int32
	}{
		{[]byte{0x06}, 3},
		{[]byte{0x7B}, -3},
		{[]byte{0x80, 0x80}, 64},
		{[]byte{0x01}, -64},
		{[]byte{0xC0, 0x00, 0x40, 0x00}, 8192},
		{[]byte{0x80, 0x01}, -8192},
		{[]byte{0xDF, 0xFF, 0xFF, 0xFE}, 268435455},
		{[]byte{0xC0, 0x00, 0x00, 0x01}, -268435456},
	}
	for _, c := range cases {
		got, _, err := decodeCompressedInt(c.in)
		if err != nil || got != c.want {
			t.Errorf("decodeCompressedInt(% x) = %d, %v; want %d", c.in, got, err, c.want)
		}
	}
}

// fakeNamer renders TypeDefOrRef coded indices as "Def<rid>", "Ref<rid>" or "Spec<rid>".
func fakeNamer(coded uint32, _ int) (string, error) {
	t, rid := cTypeDefOrRef.decode(coded)
	switch t {
	case tTypeDef:
		return "Def" + string(rune('0'+rid)), nil
	case tTypeRef:
		return "Ref" + string(rune('0'+rid)), nil
	}
	return "Spec" + string(rune('0'+rid)), nil
}

func TestReadType(t *testing.T) {
	ref := func(rid byte) byte { return rid<<2 | 1 }
	cases := []struct {
		name string
		in   []byte
		want string
	}{
		{"primitive", []byte{elemI4}, "System.Int32"},
		{"szarray", []byte{elemSZArray, elemU1}, "System.Byte[]"},
		{"byref", []byte{elemByRef, elemString}, "System.String&"},
		{"ptr", []byte{elemPtr, elemVoid}, "System.Void*"},
		{"class", []byte{elemClass, ref(3)}, "Ref3"},
		{"valuetype typedef", []byte{elemValueType, 2 << 2}, "Def2"},
		{"genericinst", []byte{elemGenericInst, elemValueType, ref(1), 1, elemU1}, "Ref1"},
		{"genericinst nested args", []byte{elemGenericInst, elemClass, ref(2), 2, elemGenericInst, elemClass, ref(1), 1, elemI4, elemSZArray, elemObject}, "Ref2"},
		{"array rank 2", []byte{elemArray, elemI4, 2, 0, 0}, "System.Int32[,]"},
		{"array rank 3 sizes lobounds", []byte{elemArray, elemR8, 3, 2, 4, 5, 3, 0x7B, 0x06, 0x80, 0x80}, "System.Double[,,]"},
		{"cmod reqd", []byte{elemCModReqd, ref(4), elemI4}, "System.Int32"},
		{"cmod opt byref", []byte{elemByRef, elemCModOpt, ref(4), elemU1}, "System.Byte&"},
		{"var", []byte{elemVar, 0}, "!0"},
		{"mvar", []byte{elemMVar, 1}, "!!1"},
		{"szarray of var", []byte{elemSZArray, elemVar, 2}, "!2[]"},
		{"fnptr", []byte{elemFnPtr, 0x00, 1, elemVoid, elemI4}, "method*"},
		{"fnptr unmanaged", []byte{elemFnPtr, 0x09, 0, elemI4}, "method*"},
		{"pinned", []byte{elemPinned, elemObject}, "System.Object"},
		{"typedbyref", []byte{elemTypedByRef}, "System.TypedReference"},
		{"native ints", []byte{elemSZArray, elemU}, "System.UIntPtr[]"},
	}
	for _, c := range cases {
		s := &sigReader{b: c.in}
		got, err := readType(s, fakeNamer, 0)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
		if s.remaining() != 0 {
			t.Errorf("%s: %d bytes left unconsumed", c.name, s.remaining())
		}
	}
}

func TestReadTypeErrors(t *testing.T) {
	for _, in := range [][]byte{
		{},
		{elemSZArray},
		{elemClass},
		{elemGenericInst, elemClass, 1 << 2, 2, elemI4},
		{elemGenericInst, elemI4, 0, 0},
		{elemArray, elemI4, 0, 0, 0},
		{elemArray, elemI4, 2, 3, 1, 1, 1, 0},
		{0x50},
	} {
		if got, err := readType(&sigReader{b: in}, fakeNamer, 0); err == nil {
			t.Errorf("readType(% x) = %q, want error", in, got)
		}
	}
	deep := make([]byte, 0, 200)
	for i := 0; i < 199; i++ {
		deep = append(deep, elemSZArray)
	}
	deep = append(deep, elemI4)
	if _, err := readType(&sigReader{b: deep}, fakeNamer, 0); err == nil {
		t.Error("deeply nested signature accepted")
	}
}

func TestReadMethodSig(t *testing.T) {
	ref := func(rid byte) byte { return rid<<2 | 1 }
	// instance !!0 M<T>(uint8[] key, int32& n, class Ref1)
	in := []byte{sigHasThis | sigGeneric, 1, 3, elemMVar, 0, elemSZArray, elemU1, elemByRef, elemI4, elemClass, ref(1)}
	m, err := readMethodSig(&sigReader{b: in}, fakeNamer, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !m.hasThis || m.varArg || m.genericParams != 1 || m.ret != "!!0" {
		t.Fatalf("unexpected header: %+v", m)
	}
	want := []string{"System.Byte[]", "System.Int32&", "Ref1"}
	if strings.Join(m.params, ",") != strings.Join(want, ",") {
		t.Fatalf("params = %v, want %v", m.params, want)
	}

	m, err = readMethodSig(&sigReader{b: []byte{sigVarArg, 1, elemVoid, elemString}}, fakeNamer, 0)
	if err != nil || !m.varArg || m.hasThis || len(m.params) != 1 {
		t.Fatalf("vararg: %+v, %v", m, err)
	}
	if _, err := readMethodSig(&sigReader{b: []byte{sigField, elemI4}}, fakeNamer, 0); err == nil {
		t.Fatal("field signature accepted as method signature")
	}
	if _, err := readMethodSig(&sigReader{b: []byte{0, 200, elemVoid}}, fakeNamer, 0); err == nil {
		t.Fatal("parameter count beyond blob accepted")
	}

	f, err := readFieldSig(&sigReader{b: []byte{sigField, elemSZArray, elemChar}}, fakeNamer)
	if err != nil || f != "System.Char[]" {
		t.Fatalf("field sig = %q, %v", f, err)
	}
}

func TestReadRejectsNonDotNet(t *testing.T) {
	for _, in := range [][]byte{nil, []byte("not a PE file at all, just some bytes padding padding padding padding")} {
		if _, err := Read(strings.NewReader(string(in)), int64(len(in))); err == nil {
			t.Errorf("Read(%q) succeeded", in)
		}
	}
}

func findType(a *Assembly, full string) *TypeDef {
	for i := range a.Types {
		if a.Types[i].FullName == full {
			return &a.Types[i]
		}
	}
	return nil
}

func paramTypes(m MethodDef) []string {
	out := make([]string, len(m.Parameters))
	for i, p := range m.Parameters {
		out[i] = p.Type
	}
	return out
}

func TestReadDotNetAssembly(t *testing.T) {
	path := os.Getenv("CRIBRATE_TEST_DOTNET_DLL")
	if path == "" {
		t.Skip("CRIBRATE_TEST_DOTNET_DLL not set")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	a, err := Read(f, info.Size())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s %s: %d types, %d exported types", a.Name, a.Version, len(a.Types), len(a.ExportedTypes))
	if len(a.Types) == 0 {
		t.Fatal("no types read")
	}
	for _, typ := range a.Types {
		if typ.FullName == "" || typ.FullName == "<Module>" {
			t.Errorf("unexpected type name %q", typ.FullName)
		}
	}
	if a.Name != "System.Security.Cryptography" {
		return
	}

	aes := findType(a, "System.Security.Cryptography.Aes")
	if aes == nil {
		t.Fatal("Aes not found")
	}
	if !aes.IsPublic() || !aes.IsAbstract() || aes.Namespace != "System.Security.Cryptography" || aes.Name != "Aes" {
		t.Errorf("Aes: flags %#x namespace %q name %q", aes.Flags, aes.Namespace, aes.Name)
	}
	if aes.Extends != "System.Security.Cryptography.SymmetricAlgorithm" {
		t.Errorf("Aes extends %q", aes.Extends)
	}
	found := false
	for _, m := range aes.Methods {
		if m.Name == "Create" && m.IsPublic() && m.IsStatic() && !m.HasThis && len(m.Parameters) == 0 {
			found = m.ReturnType == "System.Security.Cryptography.Aes"
		}
	}
	if !found {
		t.Error("Aes.Create() returning Aes not found")
	}

	gcm := findType(a, "System.Security.Cryptography.AesGcm")
	if gcm == nil {
		t.Fatal("AesGcm not found")
	}
	found = false
	for _, m := range gcm.Methods {
		if m.Name != ".ctor" || !m.IsPublic() || !m.HasThis || len(m.Parameters) != 2 {
			continue
		}
		p := m.Parameters
		if p[0].Type == "System.Byte[]" && p[1].Type == "System.Int32" && p[0].Name == "key" && p[1].Name == "tagSizeInBytes" {
			found = true
		}
	}
	if !found {
		t.Error("AesGcm..ctor(byte[] key, int tagSizeInBytes) not found")
	}

	sym := findType(a, "System.Security.Cryptography.SymmetricAlgorithm")
	if sym == nil {
		t.Fatal("SymmetricAlgorithm not found")
	}
	found = false
	for _, m := range sym.Methods {
		if m.Name == "set_Mode" && m.IsPublic() && !m.IsStatic() && m.IsSpecialName() &&
			strings.Join(paramTypes(m), ",") == "System.Security.Cryptography.CipherMode" && m.ReturnType == "System.Void" {
			found = true
		}
	}
	if !found {
		t.Error("SymmetricAlgorithm.set_Mode(CipherMode) not found")
	}

	rsa := findType(a, "System.Security.Cryptography.RSA")
	if rsa == nil {
		t.Fatal("RSA not found")
	}
	found = false
	for _, m := range rsa.Methods {
		if m.Name != "SignData" {
			continue
		}
		for _, p := range m.Parameters {
			if p.Type == "System.Security.Cryptography.HashAlgorithmName" {
				found = true
			}
		}
	}
	if !found {
		t.Error("RSA.SignData(..., HashAlgorithmName, ...) not found")
	}

	// Generic interfaces implemented via TypeSpec are erased to their definition.
	han := findType(a, "System.Security.Cryptography.HashAlgorithmName")
	if han == nil {
		t.Fatal("HashAlgorithmName not found")
	}
	if han.Extends != "System.ValueType" || !containsString(han.Interfaces, "System.IEquatable`1") {
		t.Errorf("HashAlgorithmName extends %q implements %v", han.Extends, han.Interfaces)
	}
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// TestReadDirectory reads every *.dll below CRIBRATE_TEST_DOTNET_DIR.
func TestReadDirectory(t *testing.T) {
	dir := os.Getenv("CRIBRATE_TEST_DOTNET_DIR")
	if dir == "" {
		t.Skip("CRIBRATE_TEST_DOTNET_DIR not set")
	}
	var count, types int
	start := time.Now()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.EqualFold(filepath.Ext(path), ".dll") {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		a, err := Read(f, info.Size())
		if err != nil {
			t.Errorf("%s: %v", path, err)
			return nil
		}
		count++
		types += len(a.Types)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("read %d assemblies (%d types) in %s", count, types, time.Since(start))
}
