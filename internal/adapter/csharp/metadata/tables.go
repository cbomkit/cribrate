package metadata

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"unicode/utf8"
)

// Metadata table numbers, ECMA-335 II.22.
const (
	tModule                 = 0x00
	tTypeRef                = 0x01
	tTypeDef                = 0x02
	tFieldPtr               = 0x03
	tField                  = 0x04
	tMethodPtr              = 0x05
	tMethodDef              = 0x06
	tParamPtr               = 0x07
	tParam                  = 0x08
	tInterfaceImpl          = 0x09
	tMemberRef              = 0x0A
	tConstant               = 0x0B
	tCustomAttribute        = 0x0C
	tFieldMarshal           = 0x0D
	tDeclSecurity           = 0x0E
	tClassLayout            = 0x0F
	tFieldLayout            = 0x10
	tStandAloneSig          = 0x11
	tEventMap               = 0x12
	tEventPtr               = 0x13
	tEvent                  = 0x14
	tPropertyMap            = 0x15
	tPropertyPtr            = 0x16
	tProperty               = 0x17
	tMethodSemantics        = 0x18
	tMethodImpl             = 0x19
	tModuleRef              = 0x1A
	tTypeSpec               = 0x1B
	tImplMap                = 0x1C
	tFieldRVA               = 0x1D
	tENCLog                 = 0x1E
	tENCMap                 = 0x1F
	tAssembly               = 0x20
	tAssemblyProcessor      = 0x21
	tAssemblyOS             = 0x22
	tAssemblyRef            = 0x23
	tAssemblyRefProcessor   = 0x24
	tAssemblyRefOS          = 0x25
	tFile                   = 0x26
	tExportedType           = 0x27
	tManifestResource       = 0x28
	tNestedClass            = 0x29
	tGenericParam           = 0x2A
	tMethodSpec             = 0x2B
	tGenericParamConstraint = 0x2C
	numTables               = 0x2D
)

const none = -1

type codedFamily struct {
	bits   uint
	tables []int
}

var (
	cTypeDefOrRef        = &codedFamily{2, []int{tTypeDef, tTypeRef, tTypeSpec}}
	cHasConstant         = &codedFamily{2, []int{tField, tParam, tProperty}}
	cHasCustomAttribute  = &codedFamily{5, []int{tMethodDef, tField, tTypeRef, tTypeDef, tParam, tInterfaceImpl, tMemberRef, tModule, tDeclSecurity, tProperty, tEvent, tStandAloneSig, tModuleRef, tTypeSpec, tAssembly, tAssemblyRef, tFile, tExportedType, tManifestResource, tGenericParam, tGenericParamConstraint, tMethodSpec}}
	cHasFieldMarshal     = &codedFamily{1, []int{tField, tParam}}
	cHasDeclSecurity     = &codedFamily{2, []int{tTypeDef, tMethodDef, tAssembly}}
	cMemberRefParent     = &codedFamily{3, []int{tTypeDef, tTypeRef, tModuleRef, tMethodDef, tTypeSpec}}
	cHasSemantics        = &codedFamily{1, []int{tEvent, tProperty}}
	cMethodDefOrRef      = &codedFamily{1, []int{tMethodDef, tMemberRef}}
	cMemberForwarded     = &codedFamily{1, []int{tField, tMethodDef}}
	cImplementation      = &codedFamily{2, []int{tFile, tAssemblyRef, tExportedType}}
	cCustomAttributeType = &codedFamily{3, []int{none, none, tMethodDef, tMemberRef, none}}
	cResolutionScope     = &codedFamily{2, []int{tModule, tModuleRef, tAssemblyRef, tTypeRef}}
	cTypeOrMethodDef     = &codedFamily{1, []int{tTypeDef, tMethodDef}}
)

// decode splits a coded index into its target table (none if the tag is
// unused) and row id.
func (c *codedFamily) decode(v uint32) (int, uint32) {
	tag := v & (1<<c.bits - 1)
	if int(tag) >= len(c.tables) {
		return none, 0
	}
	return c.tables[tag], v >> c.bits
}

type colKind int

const (
	colU1 colKind = iota
	colU2
	colU4
	colString
	colGUID
	colBlob
	colTable
	colCoded
)

type colSpec struct {
	kind  colKind
	table int
	coded *codedFamily
}

var (
	u1   = colSpec{kind: colU1}
	u2   = colSpec{kind: colU2}
	u4   = colSpec{kind: colU4}
	str  = colSpec{kind: colString}
	guid = colSpec{kind: colGUID}
	blob = colSpec{kind: colBlob}
)

func idx(t int) colSpec            { return colSpec{kind: colTable, table: t} }
func coded(c *codedFamily) colSpec { return colSpec{kind: colCoded, coded: c} }
func cols(c ...colSpec) []colSpec  { return c }
func schemaFor(major, minor byte) [numTables][]colSpec {
	s := [numTables][]colSpec{
		tModule:                 cols(u2, str, guid, guid, guid),
		tTypeRef:                cols(coded(cResolutionScope), str, str),
		tTypeDef:                cols(u4, str, str, coded(cTypeDefOrRef), idx(tField), idx(tMethodDef)),
		tFieldPtr:               cols(idx(tField)),
		tField:                  cols(u2, str, blob),
		tMethodPtr:              cols(idx(tMethodDef)),
		tMethodDef:              cols(u4, u2, u2, str, blob, idx(tParam)),
		tParamPtr:               cols(idx(tParam)),
		tParam:                  cols(u2, u2, str),
		tInterfaceImpl:          cols(idx(tTypeDef), coded(cTypeDefOrRef)),
		tMemberRef:              cols(coded(cMemberRefParent), str, blob),
		tConstant:               cols(u1, u1, coded(cHasConstant), blob),
		tCustomAttribute:        cols(coded(cHasCustomAttribute), coded(cCustomAttributeType), blob),
		tFieldMarshal:           cols(coded(cHasFieldMarshal), blob),
		tDeclSecurity:           cols(u2, coded(cHasDeclSecurity), blob),
		tClassLayout:            cols(u2, u4, idx(tTypeDef)),
		tFieldLayout:            cols(u4, idx(tField)),
		tStandAloneSig:          cols(blob),
		tEventMap:               cols(idx(tTypeDef), idx(tEvent)),
		tEventPtr:               cols(idx(tEvent)),
		tEvent:                  cols(u2, str, coded(cTypeDefOrRef)),
		tPropertyMap:            cols(idx(tTypeDef), idx(tProperty)),
		tPropertyPtr:            cols(idx(tProperty)),
		tProperty:               cols(u2, str, blob),
		tMethodSemantics:        cols(u2, idx(tMethodDef), coded(cHasSemantics)),
		tMethodImpl:             cols(idx(tTypeDef), coded(cMethodDefOrRef), coded(cMethodDefOrRef)),
		tModuleRef:              cols(str),
		tTypeSpec:               cols(blob),
		tImplMap:                cols(u2, coded(cMemberForwarded), str, idx(tModuleRef)),
		tFieldRVA:               cols(u4, idx(tField)),
		tENCLog:                 cols(u4, u4),
		tENCMap:                 cols(u4),
		tAssembly:               cols(u4, u2, u2, u2, u2, u4, blob, str, str),
		tAssemblyProcessor:      cols(u4),
		tAssemblyOS:             cols(u4, u4, u4),
		tAssemblyRef:            cols(u2, u2, u2, u2, u4, blob, str, str, blob),
		tAssemblyRefProcessor:   cols(u4, idx(tAssemblyRef)),
		tAssemblyRefOS:          cols(u4, u4, u4, idx(tAssemblyRef)),
		tFile:                   cols(u4, str, blob),
		tExportedType:           cols(u4, u4, str, str, coded(cImplementation)),
		tManifestResource:       cols(u4, u4, str, coded(cImplementation)),
		tNestedClass:            cols(idx(tTypeDef), idx(tTypeDef)),
		tGenericParam:           cols(u2, u2, coded(cTypeOrMethodDef), str),
		tMethodSpec:             cols(coded(cMethodDefOrRef), blob),
		tGenericParamConstraint: cols(idx(tGenericParam), coded(cTypeDefOrRef)),
	}
	// Pre-release v1.1 metadata carried an extra Kind column on GenericParam.
	if major == 1 && minor == 1 {
		s[tGenericParam] = cols(u2, u2, coded(cTypeOrMethodDef), str, coded(cTypeDefOrRef))
	}
	return s
}

type table struct {
	rows    uint32
	rowSize int
	offsets []int
	sizes   []int
	data    []byte
}

// col reads column c of the 1-based row rid. Callers guarantee rid is valid.
func (t *table) col(rid uint32, c int) uint32 {
	p := int(rid-1)*t.rowSize + t.offsets[c]
	switch t.sizes[c] {
	case 1:
		return uint32(t.data[p])
	case 2:
		return uint32(binary.LittleEndian.Uint16(t.data[p:]))
	default:
		return binary.LittleEndian.Uint32(t.data[p:])
	}
}

type tablesStream struct {
	tables  [numTables]table
	strings []byte
	blob    []byte
}

const maxRowID = 0x00FFFFFF

func parseTables(s *metadataStreams) (*tablesStream, error) {
	b := s.tables
	if len(b) < 24 {
		return nil, fmt.Errorf("metadata: truncated tables stream header")
	}
	major, minor := b[4], b[5]
	heapSizes := b[6]
	valid := binary.LittleEndian.Uint64(b[8:])
	p := 24
	var rows [64]uint32
	for i := 0; i < 64; i++ {
		if valid&(1<<uint(i)) == 0 {
			continue
		}
		if p+4 > len(b) {
			return nil, fmt.Errorf("metadata: truncated table row counts")
		}
		rows[i] = binary.LittleEndian.Uint32(b[p:])
		p += 4
		if i < numTables && rows[i] > maxRowID {
			return nil, fmt.Errorf("metadata: table %#x has too many rows (%d)", i, rows[i])
		}
	}
	if heapSizes&0x40 != 0 {
		p += 4
	}
	if p > len(b) {
		return nil, fmt.Errorf("metadata: truncated tables stream header")
	}

	// Like the CLR, #JTD only widens columns of uncompressed (#-) tables.
	large := s.forceLarge && s.uncompressed
	heapSize := func(bit byte) int {
		if large || heapSizes&bit != 0 {
			return 4
		}
		return 2
	}
	strSize, guidSize, blobSize := heapSize(0x01), heapSize(0x02), heapSize(0x04)
	tableIdxSize := func(t int) int {
		if large || rows[t] > 0xFFFF {
			return 4
		}
		return 2
	}
	codedSize := func(c *codedFamily) int {
		var max uint32
		for _, t := range c.tables {
			if t != none && rows[t] > max {
				max = rows[t]
			}
		}
		if large || uint64(max)<<c.bits > 0xFFFF {
			return 4
		}
		return 2
	}

	ts := &tablesStream{strings: s.strings, blob: s.blob}
	schema := schemaFor(major, minor)
	for t := 0; t < numTables; t++ {
		tb := &ts.tables[t]
		tb.rows = rows[t]
		tb.offsets = make([]int, len(schema[t]))
		tb.sizes = make([]int, len(schema[t]))
		for c, spec := range schema[t] {
			var n int
			switch spec.kind {
			case colU1:
				n = 1
			case colU2:
				n = 2
			case colU4:
				n = 4
			case colString:
				n = strSize
			case colGUID:
				n = guidSize
			case colBlob:
				n = blobSize
			case colTable:
				n = tableIdxSize(spec.table)
			case colCoded:
				n = codedSize(spec.coded)
			}
			tb.offsets[c] = tb.rowSize
			tb.sizes[c] = n
			tb.rowSize += n
		}
		size := uint64(tb.rowSize) * uint64(tb.rows)
		if uint64(p)+size > uint64(len(b)) {
			return nil, fmt.Errorf("metadata: table %#x (%d rows) extends beyond tables stream", t, tb.rows)
		}
		tb.data = b[p : p+int(size)]
		p += int(size)
	}
	return ts, nil
}

func (ts *tablesStream) str(i uint32) (string, error) {
	if i == 0 {
		return "", nil
	}
	if uint64(i) >= uint64(len(ts.strings)) {
		return "", fmt.Errorf("metadata: string index %#x out of range", i)
	}
	rest := ts.strings[i:]
	end := bytes.IndexByte(rest, 0)
	if end < 0 {
		return "", fmt.Errorf("metadata: unterminated string at %#x", i)
	}
	s := rest[:end]
	if !utf8.Valid(s) {
		return string(bytes.ToValidUTF8(s, []byte("\uFFFD"))), nil
	}
	return string(s), nil
}

func (ts *tablesStream) blobAt(i uint32) ([]byte, error) {
	if uint64(i) >= uint64(len(ts.blob)) {
		if i == 0 {
			return nil, nil
		}
		return nil, fmt.Errorf("metadata: blob index %#x out of range", i)
	}
	n, k, err := decodeCompressedUint(ts.blob[i:])
	if err != nil {
		return nil, fmt.Errorf("metadata: blob at %#x: %w", i, err)
	}
	start := uint64(i) + uint64(k)
	end := start + uint64(n)
	if end > uint64(len(ts.blob)) {
		return nil, fmt.Errorf("metadata: blob at %#x extends beyond heap", i)
	}
	return ts.blob[start:end], nil
}
