package metadata

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"testing"
)

var le = binary.LittleEndian

// testImage assembles a minimal PE image with small heaps and tables, so every
// index column is 2 bytes wide.
type testImage struct {
	strings    []byte
	blob       []byte
	rows       [numTables][][]uint32
	tablesName string
}

func newTestImage() *testImage {
	return &testImage{strings: []byte{0}, blob: []byte{0}, tablesName: "#~"}
}

func (m *testImage) str(s string) uint32 {
	off := uint32(len(m.strings))
	m.strings = append(append(m.strings, s...), 0)
	return off
}

func (m *testImage) sig(b ...byte) uint32 {
	off := uint32(len(m.blob))
	m.blob = append(append(m.blob, byte(len(b))), b...)
	return off
}

func (m *testImage) add(t int, cols ...uint32) uint32 {
	m.rows[t] = append(m.rows[t], cols)
	return uint32(len(m.rows[t]))
}

func enc(c *codedFamily, t int, rid uint32) uint32 {
	for tag, ct := range c.tables {
		if ct == t {
			return rid<<c.bits | uint32(tag)
		}
	}
	panic("table not in coded index family")
}

func pad4(b []byte) []byte {
	out := append([]byte(nil), b...)
	for len(out)%4 != 0 {
		out = append(out, 0)
	}
	return out
}

func (m *testImage) tablesStream() []byte {
	schema := schemaFor(2, 0)
	buf := []byte{0, 0, 0, 0, 2, 0, 0, 1}
	var valid uint64
	for t := range m.rows {
		if len(m.rows[t]) > 0 {
			valid |= 1 << uint(t)
		}
	}
	buf = le.AppendUint64(buf, valid)
	buf = le.AppendUint64(buf, 0)
	for t := range m.rows {
		if len(m.rows[t]) > 0 {
			buf = le.AppendUint32(buf, uint32(len(m.rows[t])))
		}
	}
	for t, rows := range m.rows {
		for _, row := range rows {
			if len(row) != len(schema[t]) {
				panic("wrong column count")
			}
			for c, v := range row {
				switch schema[t][c].kind {
				case colU1:
					buf = append(buf, byte(v))
				case colU4:
					buf = le.AppendUint32(buf, v)
				default:
					buf = le.AppendUint16(buf, uint16(v))
				}
			}
		}
	}
	return buf
}

func (m *testImage) build(pe64 bool) []byte {
	streams := []struct {
		name string
		data []byte
	}{
		{m.tablesName, pad4(m.tablesStream())},
		{"#Strings", pad4(m.strings)},
		{"#US", []byte{0, 0, 0, 0}},
		{"#GUID", nil},
		{"#Blob", pad4(m.blob)},
	}
	version := []byte("v4.0.30319\x00\x00")
	root := le.AppendUint32(nil, 0x424A5342)
	root = le.AppendUint16(root, 1)
	root = le.AppendUint16(root, 1)
	root = le.AppendUint32(root, 0)
	root = le.AppendUint32(root, uint32(len(version)))
	root = append(root, version...)
	root = append(root, 0, 0)
	root = le.AppendUint16(root, uint16(len(streams)))
	off := len(root)
	for _, s := range streams {
		off += 8 + len(pad4([]byte(s.name+"\x00")))
	}
	var body []byte
	for _, s := range streams {
		root = le.AppendUint32(root, uint32(off))
		root = le.AppendUint32(root, uint32(len(s.data)))
		root = append(root, pad4([]byte(s.name+"\x00"))...)
		body = append(body, s.data...)
		off += len(s.data)
	}
	root = append(root, body...)

	const sectRVA, sectOff, cliSize = 0x2000, 0x200, 72
	section := make([]byte, cliSize)
	le.PutUint32(section[0:], cliSize)
	le.PutUint16(section[4:], 2)
	le.PutUint16(section[6:], 5)
	le.PutUint32(section[8:], sectRVA+cliSize)
	le.PutUint32(section[12:], uint32(len(root)))
	le.PutUint32(section[16:], 1)
	section = append(section, root...)
	raw := append([]byte(nil), section...)
	for len(raw)%0x200 != 0 {
		raw = append(raw, 0)
	}

	optSize, dirs, magic := 224, 96, uint16(0x10b)
	if pe64 {
		optSize, dirs, magic = 240, 112, 0x20b
	}
	img := make([]byte, sectOff+len(raw))
	img[0], img[1] = 'M', 'Z'
	le.PutUint32(img[0x3C:], 0x40)
	copy(img[0x40:], "PE\x00\x00")
	coff := img[0x44:]
	le.PutUint16(coff[0:], 0x14c)
	le.PutUint16(coff[2:], 1)
	le.PutUint16(coff[16:], uint16(optSize))
	le.PutUint16(coff[18:], 0x2102)
	opt := img[0x58:]
	le.PutUint16(opt[0:], magic)
	le.PutUint32(opt[dirs-4:], 16)
	le.PutUint32(opt[dirs+14*8:], sectRVA)
	le.PutUint32(opt[dirs+14*8+4:], cliSize)
	sec := img[0x58+optSize:]
	copy(sec, ".text")
	le.PutUint32(sec[8:], uint32(len(section)))
	le.PutUint32(sec[12:], sectRVA)
	le.PutUint32(sec[16:], uint32(len(raw)))
	le.PutUint32(sec[20:], sectOff)
	copy(img[sectOff:], raw)
	return img
}

// demoImage describes, in C# terms:
//
//	namespace Demo {
//	  public class Widget<T> : IEnumerable<int> {
//	    public const int Count;
//	    public Widget();
//	    public static Environment.SpecialFolder Run([Optional] string name, out int result, params object[] args);
//	    public sealed class Inner { public byte[] Data; public U Map<U>(T); }
//	  }
//	}
//
// plus forwarders for Demo.Old.Forwarded and its nested type Child. With
// uncompressed set it uses a "#-" stream whose MethodPtr table reorders the
// physical MethodDef rows.
func demoImage(uncompressed, pe64 bool) []byte {
	m := newTestImage()
	m.add(tModule, 0, m.str("Demo.dll"), 0, 0, 0)
	asmRef := m.add(tAssemblyRef, 9, 0, 0, 0, 0, 0, m.str("System.Runtime"), 0, 0)
	scope := enc(cResolutionScope, tAssemblyRef, asmRef)
	object := m.add(tTypeRef, scope, m.str("Object"), m.str("System"))
	paramArray := m.add(tTypeRef, scope, m.str("ParamArrayAttribute"), m.str("System"))
	enumerable := m.add(tTypeRef, scope, m.str("IEnumerable`1"), m.str("System.Collections.Generic"))
	env := m.add(tTypeRef, scope, m.str("Environment"), m.str("System"))
	folder := m.add(tTypeRef, enc(cResolutionScope, tTypeRef, env), m.str("SpecialFolder"), 0)
	spec := m.add(tTypeSpec, m.sig(elemGenericInst, elemClass, byte(enc(cTypeDefOrRef, tTypeRef, enumerable)), 1, elemI4))

	objectTok := enc(cTypeDefOrRef, tTypeRef, object)
	m.add(tTypeDef, 0, m.str("<Module>"), 0, 0, 1, 1)
	widget := m.add(tTypeDef, 0x100001, m.str("Widget`1"), m.str("Demo"), objectTok, 1, 1)
	inner := m.add(tTypeDef, 0x100102, m.str("Inner"), 0, objectTok, 2, 3)

	m.add(tField, 0x56, m.str("Count"), m.sig(sigField, elemI4))
	m.add(tField, 0x6, m.str("Data"), m.sig(sigField, elemSZArray, elemU1))

	m.add(tParam, 0, 0, 0)
	m.add(tParam, paramOptional, 1, m.str("name"))
	m.add(tParam, paramOut, 2, m.str("result"))
	args := m.add(tParam, 0, 3, m.str("args"))
	end := args + 1

	ctor := []uint32{0, 0, 0x1886, m.str(".ctor"), m.sig(sigHasThis, 0, elemVoid), 1}
	run := []uint32{0, 0, 0x96, m.str("Run"), m.sig(0, 3, elemValueType, byte(enc(cTypeDefOrRef, tTypeRef, folder)),
		elemString, elemByRef, elemI4, elemSZArray, elemObject), 1}
	mapSig := m.sig(sigHasThis|sigGeneric, 1, 1, elemMVar, 0, elemVar, 0)
	var mapRid uint32
	if uncompressed {
		m.tablesName = "#-"
		m.add(tMethodDef, ctor...)
		mapRid = m.add(tMethodDef, 0, 0, 0x86, m.str("Map"), mapSig, 1)
		m.add(tMethodDef, run...)
		m.add(tMethodPtr, 1)
		m.add(tMethodPtr, 3)
		m.add(tMethodPtr, 2)
	} else {
		m.add(tMethodDef, ctor...)
		m.add(tMethodDef, run...)
		mapRid = m.add(tMethodDef, 0, 0, 0x86, m.str("Map"), mapSig, end)
	}

	ctorRef := m.add(tMemberRef, enc(cMemberRefParent, tTypeRef, paramArray), m.str(".ctor"), m.sig(sigHasThis, 0, elemVoid))
	m.add(tCustomAttribute, enc(cHasCustomAttribute, tParam, args), enc(cCustomAttributeType, tMemberRef, ctorRef), m.sig(1, 0, 0, 0))
	m.add(tInterfaceImpl, widget, enc(cTypeDefOrRef, tTypeSpec, spec))
	m.add(tNestedClass, inner, widget)
	m.add(tGenericParam, 0, 0, enc(cTypeOrMethodDef, tTypeDef, widget), m.str("T"))
	m.add(tGenericParam, 0, 0, enc(cTypeOrMethodDef, tMethodDef, mapRid), m.str("U"))
	m.add(tAssembly, 0x8004, 1, 2, 3, 4, 0, 0, m.str("Demo"), 0)
	fwd := m.add(tExportedType, 0x200000, 0, m.str("Forwarded"), m.str("Demo.Old"), enc(cImplementation, tAssemblyRef, asmRef))
	m.add(tExportedType, 0x2, 0, m.str("Child"), 0, enc(cImplementation, tExportedType, fwd))
	return m.build(pe64)
}

func TestReadSynthetic(t *testing.T) {
	for _, variant := range []struct {
		name               string
		uncompressed, pe64 bool
	}{
		{"compressed/PE32", false, false},
		{"compressed/PE32+", false, true},
		{"uncompressed/PE32", true, false},
	} {
		t.Run(variant.name, func(t *testing.T) {
			img := demoImage(variant.uncompressed, variant.pe64)
			a, err := Read(bytes.NewReader(img), int64(len(img)))
			if err != nil {
				t.Fatal(err)
			}
			checkDemo(t, a)
		})
	}
}

func checkDemo(t *testing.T, a *Assembly) {
	t.Helper()
	if a.Name != "Demo" || a.Version != "1.2.3.4" {
		t.Errorf("assembly %q %q", a.Name, a.Version)
	}
	if want := []string{"Demo.Old.Forwarded", "Demo.Old.Forwarded+Child"}; !reflect.DeepEqual(a.ExportedTypes, want) {
		t.Errorf("exported types %v, want %v", a.ExportedTypes, want)
	}
	if len(a.Types) != 2 {
		t.Fatalf("got %d types, want 2", len(a.Types))
	}

	w := a.Types[0]
	if w.FullName != "Demo.Widget`1" || w.Namespace != "Demo" || w.Name != "Widget`1" || w.Enclosing != "" {
		t.Errorf("widget names: %+v", w)
	}
	if !w.IsPublic() || w.IsSealed() || w.IsInterface() || w.GenericParams != 1 {
		t.Errorf("widget flags %#x generic params %d", w.Flags, w.GenericParams)
	}
	if w.Extends != "System.Object" || !reflect.DeepEqual(w.Interfaces, []string{"System.Collections.Generic.IEnumerable`1"}) {
		t.Errorf("widget extends %q implements %v", w.Extends, w.Interfaces)
	}
	if want := []FieldDef{{Name: "Count", Flags: 0x56, Type: "System.Int32"}}; !reflect.DeepEqual(w.Fields, want) {
		t.Errorf("widget fields %+v", w.Fields)
	}
	if !w.Fields[0].IsPublic() || !w.Fields[0].IsStatic() || !w.Fields[0].IsLiteral() {
		t.Errorf("Count flag helpers wrong")
	}
	if len(w.Methods) != 2 || w.Methods[0].Name != ".ctor" || w.Methods[1].Name != "Run" {
		t.Fatalf("widget methods %+v", w.Methods)
	}
	ctor := w.Methods[0]
	if !ctor.HasThis || !ctor.IsPublic() || !ctor.IsSpecialName() || ctor.IsStatic() || ctor.ReturnType != "System.Void" || len(ctor.Parameters) != 0 {
		t.Errorf("ctor %+v", ctor)
	}
	run := w.Methods[1]
	if run.HasThis || !run.IsStatic() || !run.IsPublic() || run.ReturnType != "System.Environment+SpecialFolder" {
		t.Errorf("Run %+v", run)
	}
	wantParams := []ParamDef{
		{Name: "name", Type: "System.String", Optional: true},
		{Name: "result", Type: "System.Int32&", Out: true},
		{Name: "args", Type: "System.Object[]", ParamArray: true},
	}
	if !reflect.DeepEqual(run.Parameters, wantParams) {
		t.Errorf("Run parameters\n got %+v\nwant %+v", run.Parameters, wantParams)
	}

	in := a.Types[1]
	if in.FullName != "Demo.Widget`1+Inner" || in.Namespace != "Demo" || in.Name != "Inner" || in.Enclosing != "Demo.Widget`1" {
		t.Errorf("inner names: %+v", in)
	}
	if !in.IsPublic() || !in.IsSealed() || in.GenericParams != 0 {
		t.Errorf("inner flags %#x", in.Flags)
	}
	if want := []FieldDef{{Name: "Data", Flags: 0x6, Type: "System.Byte[]"}}; !reflect.DeepEqual(in.Fields, want) {
		t.Errorf("inner fields %+v", in.Fields)
	}
	if len(in.Methods) != 1 {
		t.Fatalf("inner methods %+v", in.Methods)
	}
	mp := in.Methods[0]
	if mp.Name != "Map" || mp.GenericParams != 1 || !mp.HasThis || mp.ReturnType != "!!0" ||
		!reflect.DeepEqual(mp.Parameters, []ParamDef{{Type: "!0"}}) {
		t.Errorf("Map %+v", mp)
	}
}

func TestReadSyntheticTruncated(t *testing.T) {
	img := demoImage(false, false)
	md, err := cliMetadata(img)
	if err != nil {
		t.Fatal(err)
	}
	mdEnd := cap(img) - cap(md) + len(md)
	for n := 0; n < mdEnd; n++ {
		if _, err := Read(bytes.NewReader(img[:n]), int64(n)); err == nil {
			t.Fatalf("Read of %d/%d bytes succeeded", n, len(img))
		}
	}
}

func TestReadSyntheticCorrupt(t *testing.T) {
	img := demoImage(false, false)
	mut := append([]byte(nil), img...)
	// Point Widget's FieldList past the end of the Field table.
	md, err := cliMetadata(mut)
	if err != nil {
		t.Fatal(err)
	}
	streams, err := parseMetadataRoot(md)
	if err != nil {
		t.Fatal(err)
	}
	ts, err := parseTables(streams)
	if err != nil {
		t.Fatal(err)
	}
	td := &ts.tables[tTypeDef]
	td.data[td.rowSize+td.offsets[4]] = 9
	if _, err := newReader(ts, false).assembly(); err == nil {
		t.Fatal("out-of-range FieldList accepted")
	}

	if _, err := Read(bytes.NewReader(mut[:0x200]), 0x200); err == nil {
		t.Fatal("image without section data accepted")
	}
	noCLI := append([]byte(nil), img...)
	le.PutUint32(noCLI[0x58+96+14*8:], 0)
	if _, err := Read(bytes.NewReader(noCLI), int64(len(noCLI))); err != ErrNotDotNet {
		t.Fatalf("got %v, want ErrNotDotNet", err)
	}
}

func FuzzRead(f *testing.F) {
	f.Add(demoImage(false, false))
	f.Add(demoImage(true, true))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Read(bytes.NewReader(data), int64(len(data)))
	})
}

func tablesWithRows(heapSizes byte, extra bool, rows map[int]uint32) *metadataStreams {
	hdr := []byte{0, 0, 0, 0, 2, 0, heapSizes, 1}
	var valid uint64
	for t := range rows {
		valid |= 1 << uint(t)
	}
	hdr = le.AppendUint64(hdr, valid)
	hdr = le.AppendUint64(hdr, 0)
	for t := 0; t < 64; t++ {
		if n, ok := rows[t]; ok {
			hdr = le.AppendUint32(hdr, n)
		}
	}
	if extra {
		hdr = le.AppendUint32(hdr, 0xFFFFFFFF)
	}
	return &metadataStreams{tables: append(hdr, make([]byte, 4<<20)...)}
}

func TestTableRowSizes(t *testing.T) {
	cases := []struct {
		name      string
		heapSizes byte
		rows      map[int]uint32
		table     int
		want      int
	}{
		{"small InterfaceImpl", 0, map[int]uint32{tTypeDef: 0x3FFF, tInterfaceImpl: 1}, tInterfaceImpl, 4},
		{"coded TypeDefOrRef grows at 2^14 rows", 0, map[int]uint32{tTypeDef: 0x4000, tInterfaceImpl: 1}, tInterfaceImpl, 6},
		{"simple TypeDef index grows past 0xFFFF", 0, map[int]uint32{tTypeDef: 0x10000, tInterfaceImpl: 1}, tInterfaceImpl, 8},
		{"coded via TypeSpec rows", 0, map[int]uint32{tTypeSpec: 0x4000, tInterfaceImpl: 1}, tInterfaceImpl, 6},
		{"HasCustomAttribute 5 bits", 0, map[int]uint32{tMethodDef: 0x800, tCustomAttribute: 1}, tCustomAttribute, 8},
		{"HasCustomAttribute small", 0, map[int]uint32{tMethodDef: 0x7FF, tCustomAttribute: 1}, tCustomAttribute, 6},
		{"CustomAttributeType 3 bits", 0, map[int]uint32{tMemberRef: 0x2000, tCustomAttribute: 1}, tCustomAttribute, 10},
		{"big heaps", 0x07, map[int]uint32{tModule: 1}, tModule, 2 + 4*4},
		{"TypeDef with big strings and Field index", 0x01, map[int]uint32{tField: 0x10000, tTypeDef: 1}, tTypeDef, 4 + 4 + 4 + 2 + 4 + 2},
		{"ResolutionScope 2 bits", 0, map[int]uint32{tAssemblyRef: 0x4000, tTypeRef: 1}, tTypeRef, 4 + 2 + 2},
		{"GenericParam owner", 0, map[int]uint32{tMethodDef: 0x8000, tGenericParam: 1}, tGenericParam, 2 + 2 + 4 + 2},
	}
	for _, c := range cases {
		ts, err := parseTables(tablesWithRows(c.heapSizes, false, c.rows))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := ts.tables[c.table].rowSize; got != c.want {
			t.Errorf("%s: row size %d, want %d", c.name, got, c.want)
		}
	}
}

func TestTablesExtraData(t *testing.T) {
	s := tablesWithRows(0x40, true, map[int]uint32{tModule: 1})
	le.PutUint16(s.tables[24+4+4:], 0xBEEF)
	ts, err := parseTables(s)
	if err != nil {
		t.Fatal(err)
	}
	if got := ts.tables[tModule].col(1, 0); got != 0xBEEF {
		t.Fatalf("Module.Generation = %#x, want 0xBEEF", got)
	}
}
