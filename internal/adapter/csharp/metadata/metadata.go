// Package metadata reads ECMA-335 (CLI) metadata from .NET PE images so the
// public API of assemblies can be inventoried without a .NET SDK.
package metadata

import (
	"errors"
	"fmt"
	"io"
)

// ErrNotDotNet is returned for PE images without a CLI header.
var ErrNotDotNet = errors.New("metadata: PE image has no CLI header (not a .NET assembly)")

// maxImageSize bounds the in-memory copy of an image.
const maxImageSize = 1 << 30

type Assembly struct {
	Name          string // Assembly table name; "" for modules without an Assembly row
	Version       string // "major.minor.build.revision"
	Types         []TypeDef
	ExportedTypes []string // type forwarders; nested ones use "Outer+Inner"
}

// TypeDef is a TypeDef row. Type references are rendered as full names with
// generic arguments erased (see the package tests for the rendering rules).
type TypeDef struct {
	Namespace     string // outermost enclosing type's namespace for nested types
	Name          string // metadata name including any arity suffix, e.g. "IEnumerable`1"
	FullName      string // "Namespace.Outer+Inner"
	Enclosing     string // FullName of the enclosing type, "" if not nested
	Flags         uint32 // TypeAttributes
	Extends       string
	Interfaces    []string
	Methods       []MethodDef
	Fields        []FieldDef
	GenericParams int
}

type MethodDef struct {
	Name          string
	Flags         uint16 // MethodAttributes
	ImplFlags     uint16 // MethodImplAttributes
	ReturnType    string
	Parameters    []ParamDef // signature order, excluding the return value
	GenericParams int
	HasThis       bool
	VarArg        bool
}

type ParamDef struct {
	Name       string // "" when the method has no Param row for this position
	Type       string
	Optional   bool // ParamAttributes Optional or HasDefault
	ParamArray bool // carries System.ParamArrayAttribute
	In, Out    bool
}

type FieldDef struct {
	Name  string
	Flags uint16 // FieldAttributes
	Type  string
}

// IsPublic reports Public or NestedPublic visibility; enclosing types are not checked.
func (t TypeDef) IsPublic() bool {
	v := t.Flags & 0x7
	return v == 1 || v == 2
}
func (t TypeDef) IsInterface() bool { return t.Flags&0x20 != 0 }
func (t TypeDef) IsAbstract() bool  { return t.Flags&0x80 != 0 }
func (t TypeDef) IsSealed() bool    { return t.Flags&0x100 != 0 }

func (m MethodDef) IsPublic() bool      { return m.Flags&0x7 == 6 }
func (m MethodDef) IsStatic() bool      { return m.Flags&0x10 != 0 }
func (m MethodDef) IsAbstract() bool    { return m.Flags&0x400 != 0 }
func (m MethodDef) IsSpecialName() bool { return m.Flags&0x800 != 0 }

func (f FieldDef) IsPublic() bool  { return f.Flags&0x7 == 6 }
func (f FieldDef) IsStatic() bool  { return f.Flags&0x10 != 0 }
func (f FieldDef) IsLiteral() bool { return f.Flags&0x40 != 0 }

const (
	paramIn         = 0x1
	paramOut        = 0x2
	paramOptional   = 0x10
	paramHasDefault = 0x1000
)

// Read parses the CLI metadata of a PE image. It returns an error for non-.NET PE files
// or malformed metadata, never a silently truncated result.
func Read(r io.ReaderAt, size int64) (*Assembly, error) {
	if size < 0 || size > maxImageSize {
		return nil, fmt.Errorf("metadata: unsupported image size %d", size)
	}
	data := make([]byte, size)
	if n, err := r.ReadAt(data, 0); n != len(data) {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return nil, fmt.Errorf("metadata: reading image: %w", err)
	}
	md, err := cliMetadata(data)
	if err != nil {
		return nil, err
	}
	streams, err := parseMetadataRoot(md)
	if err != nil {
		return nil, err
	}
	ts, err := parseTables(streams)
	if err != nil {
		return nil, err
	}
	return newReader(ts, streams.uncompressed).assembly()
}

type reader struct {
	ts           *tablesStream
	uncompressed bool

	typeRefNames  []string // by rid, valid once typeRefState is stateDone
	typeRefState  []uint8
	typeDefNames  []typeName
	typeSpecNames []string
	typeSpecState []uint8
}

type typeName struct {
	namespace, name, full, enclosing string
}

const (
	stateNew uint8 = iota
	stateBusy
	stateDone
)

func newReader(ts *tablesStream, uncompressed bool) *reader {
	return &reader{
		ts:            ts,
		uncompressed:  uncompressed,
		typeRefNames:  make([]string, ts.tables[tTypeRef].rows+1),
		typeRefState:  make([]uint8, ts.tables[tTypeRef].rows+1),
		typeSpecNames: make([]string, ts.tables[tTypeSpec].rows+1),
		typeSpecState: make([]uint8, ts.tables[tTypeSpec].rows+1),
	}
}

func (r *reader) tbl(t int) *table { return &r.ts.tables[t] }

func (r *reader) checkRid(t int, rid uint32) error {
	if rid == 0 || rid > r.tbl(t).rows {
		return fmt.Errorf("metadata: reference to row %d of table %#x (%d rows)", rid, t, r.tbl(t).rows)
	}
	return nil
}

func (r *reader) strCol(t int, rid uint32, c int) (string, error) {
	return r.ts.str(r.tbl(t).col(rid, c))
}

func (r *reader) assembly() (*Assembly, error) {
	a := &Assembly{}
	if at := r.tbl(tAssembly); at.rows > 0 {
		name, err := r.strCol(tAssembly, 1, 7)
		if err != nil {
			return nil, err
		}
		a.Name = name
		a.Version = fmt.Sprintf("%d.%d.%d.%d", at.col(1, 1), at.col(1, 2), at.col(1, 3), at.col(1, 4))
	}
	if err := r.resolveTypeDefNames(); err != nil {
		return nil, err
	}
	types, err := r.typeDefs()
	if err != nil {
		return nil, err
	}
	a.Types = types
	exported, err := r.exportedTypes()
	if err != nil {
		return nil, err
	}
	a.ExportedTypes = exported
	return a, nil
}

func (r *reader) resolveTypeDefNames() error {
	td := r.tbl(tTypeDef)
	enclosing := make([]uint32, td.rows+1)
	nc := r.tbl(tNestedClass)
	for i := uint32(1); i <= nc.rows; i++ {
		nested, outer := nc.col(i, 0), nc.col(i, 1)
		if err := r.checkRid(tTypeDef, nested); err != nil {
			return fmt.Errorf("NestedClass row %d: %w", i, err)
		}
		if err := r.checkRid(tTypeDef, outer); err != nil {
			return fmt.Errorf("NestedClass row %d: %w", i, err)
		}
		if nested == outer {
			return fmt.Errorf("metadata: type %d is nested in itself", nested)
		}
		enclosing[nested] = outer
	}

	r.typeDefNames = make([]typeName, td.rows+1)
	state := make([]uint8, td.rows+1)
	var resolve func(rid uint32) error
	resolve = func(rid uint32) error {
		switch state[rid] {
		case stateDone:
			return nil
		case stateBusy:
			return fmt.Errorf("metadata: cyclic NestedClass chain at type %d", rid)
		}
		state[rid] = stateBusy
		name, err := r.strCol(tTypeDef, rid, 1)
		if err != nil {
			return err
		}
		ns, err := r.strCol(tTypeDef, rid, 2)
		if err != nil {
			return err
		}
		n := typeName{namespace: ns, name: name}
		if outer := enclosing[rid]; outer != 0 {
			if err := resolve(outer); err != nil {
				return err
			}
			o := r.typeDefNames[outer]
			n.namespace = o.namespace
			n.enclosing = o.full
			n.full = o.full + "+" + name
		} else {
			n.full = joinName(ns, name)
		}
		r.typeDefNames[rid] = n
		state[rid] = stateDone
		return nil
	}
	for rid := uint32(1); rid <= td.rows; rid++ {
		if err := resolve(rid); err != nil {
			return err
		}
	}
	return nil
}

func joinName(ns, name string) string {
	if ns == "" {
		return name
	}
	return ns + "." + name
}

func (r *reader) typeRefName(rid uint32) (string, error) {
	if err := r.checkRid(tTypeRef, rid); err != nil {
		return "", err
	}
	switch r.typeRefState[rid] {
	case stateDone:
		return r.typeRefNames[rid], nil
	case stateBusy:
		return "", fmt.Errorf("metadata: cyclic TypeRef resolution scope at row %d", rid)
	}
	r.typeRefState[rid] = stateBusy
	name, err := r.strCol(tTypeRef, rid, 1)
	if err != nil {
		return "", err
	}
	ns, err := r.strCol(tTypeRef, rid, 2)
	if err != nil {
		return "", err
	}
	full := joinName(ns, name)
	if scopeTable, scopeRid := cResolutionScope.decode(r.tbl(tTypeRef).col(rid, 0)); scopeTable == tTypeRef && scopeRid != 0 {
		outer, err := r.typeRefName(scopeRid)
		if err != nil {
			return "", err
		}
		full = outer + "+" + name
	}
	r.typeRefNames[rid] = full
	r.typeRefState[rid] = stateDone
	return full, nil
}

func (r *reader) typeSpecName(rid uint32, depth int) (string, error) {
	if err := r.checkRid(tTypeSpec, rid); err != nil {
		return "", err
	}
	switch r.typeSpecState[rid] {
	case stateDone:
		return r.typeSpecNames[rid], nil
	case stateBusy:
		return "", fmt.Errorf("metadata: recursive TypeSpec %d", rid)
	}
	r.typeSpecState[rid] = stateBusy
	b, err := r.ts.blobAt(r.tbl(tTypeSpec).col(rid, 0))
	if err != nil {
		return "", err
	}
	name, err := readType(&sigReader{b: b}, r.typeName, depth+1)
	if err != nil {
		return "", fmt.Errorf("TypeSpec %d: %w", rid, err)
	}
	r.typeSpecNames[rid] = name
	r.typeSpecState[rid] = stateDone
	return name, nil
}

// typeName renders a TypeDefOrRef(OrSpec) coded token.
func (r *reader) typeName(codedTok uint32, depth int) (string, error) {
	t, rid := cTypeDefOrRef.decode(codedTok)
	switch t {
	case tTypeDef:
		if err := r.checkRid(tTypeDef, rid); err != nil {
			return "", err
		}
		return r.typeDefNames[rid].full, nil
	case tTypeRef:
		return r.typeRefName(rid)
	case tTypeSpec:
		return r.typeSpecName(rid, depth)
	default:
		return "", fmt.Errorf("metadata: invalid TypeDefOrRef coded index %#x", codedTok)
	}
}

// listRange returns the half-open row range [start, end) owned by row rid of
// table owner through list column c, which points into table target.
func (r *reader) listRange(owner int, rid uint32, c int, target int) (uint32, uint32, error) {
	ot := r.tbl(owner)
	limit := r.tbl(target).rows + 1
	start := ot.col(rid, c)
	end := limit
	if rid < ot.rows {
		if next := ot.col(rid+1, c); next != 0 {
			end = next
		}
	}
	if start == 0 {
		return 0, 0, nil
	}
	if start > limit || end > limit || end < start {
		return 0, 0, fmt.Errorf("metadata: invalid member list [%d, %d) in row %d of table %#x (target has %d rows)", start, end, rid, owner, limit-1)
	}
	return start, end, nil
}

// physical maps a logical list position through a pointer table (only used by
// uncompressed "#-" metadata).
func (r *reader) physical(ptr, target int, i uint32) (uint32, error) {
	pt := r.tbl(ptr)
	if !r.uncompressed || pt.rows == 0 {
		return i, nil
	}
	if i == 0 || i > pt.rows {
		return 0, fmt.Errorf("metadata: pointer table %#x index %d out of range", ptr, i)
	}
	rid := pt.col(i, 0)
	if err := r.checkRid(target, rid); err != nil {
		return 0, err
	}
	return rid, nil
}

func (r *reader) listTarget(ptr, target int) int {
	if r.uncompressed && r.tbl(ptr).rows > 0 {
		return ptr
	}
	return target
}

func (r *reader) typeDefs() ([]TypeDef, error) {
	td := r.tbl(tTypeDef)
	if td.rows == 0 {
		return nil, nil
	}

	interfaces := make([][]string, td.rows+1)
	ii := r.tbl(tInterfaceImpl)
	for i := uint32(1); i <= ii.rows; i++ {
		class := ii.col(i, 0)
		if err := r.checkRid(tTypeDef, class); err != nil {
			return nil, fmt.Errorf("InterfaceImpl row %d: %w", i, err)
		}
		name, err := r.typeName(ii.col(i, 1), 0)
		if err != nil {
			return nil, fmt.Errorf("InterfaceImpl row %d: %w", i, err)
		}
		interfaces[class] = append(interfaces[class], name)
	}

	typeGenerics := make([]int, td.rows+1)
	methodGenerics := make(map[uint32]int)
	gp := r.tbl(tGenericParam)
	for i := uint32(1); i <= gp.rows; i++ {
		t, rid := cTypeOrMethodDef.decode(gp.col(i, 2))
		if t == none {
			return nil, fmt.Errorf("metadata: GenericParam row %d has invalid owner", i)
		}
		if err := r.checkRid(t, rid); err != nil {
			return nil, fmt.Errorf("GenericParam row %d: %w", i, err)
		}
		if t == tTypeDef {
			typeGenerics[rid]++
		} else {
			methodGenerics[rid]++
		}
	}

	paramArray, err := r.paramArrayParams()
	if err != nil {
		return nil, err
	}

	fieldList := r.listTarget(tFieldPtr, tField)
	methodList := r.listTarget(tMethodPtr, tMethodDef)
	types := make([]TypeDef, 0, td.rows-1)
	for rid := uint32(2); rid <= td.rows; rid++ {
		n := r.typeDefNames[rid]
		t := TypeDef{
			Namespace:     n.namespace,
			Name:          n.name,
			FullName:      n.full,
			Enclosing:     n.enclosing,
			Flags:         td.col(rid, 0),
			Interfaces:    interfaces[rid],
			GenericParams: typeGenerics[rid],
		}
		if ext := td.col(rid, 3); ext>>cTypeDefOrRef.bits != 0 {
			if t.Extends, err = r.typeName(ext, 0); err != nil {
				return nil, fmt.Errorf("type %s: base type: %w", n.full, err)
			}
		}

		start, end, err := r.listRange(tTypeDef, rid, 4, fieldList)
		if err != nil {
			return nil, fmt.Errorf("type %s: %w", n.full, err)
		}
		for i := start; i < end; i++ {
			frid, err := r.physical(tFieldPtr, tField, i)
			if err != nil {
				return nil, fmt.Errorf("type %s: %w", n.full, err)
			}
			f, err := r.field(frid)
			if err != nil {
				return nil, fmt.Errorf("type %s: %w", n.full, err)
			}
			t.Fields = append(t.Fields, f)
		}

		start, end, err = r.listRange(tTypeDef, rid, 5, methodList)
		if err != nil {
			return nil, fmt.Errorf("type %s: %w", n.full, err)
		}
		for i := start; i < end; i++ {
			mrid, err := r.physical(tMethodPtr, tMethodDef, i)
			if err != nil {
				return nil, fmt.Errorf("type %s: %w", n.full, err)
			}
			m, err := r.method(mrid, paramArray)
			if err != nil {
				return nil, fmt.Errorf("type %s: %w", n.full, err)
			}
			if m.GenericParams == 0 {
				m.GenericParams = methodGenerics[mrid]
			}
			t.Methods = append(t.Methods, m)
		}
		types = append(types, t)
	}
	return types, nil
}

func (r *reader) field(rid uint32) (FieldDef, error) {
	ft := r.tbl(tField)
	name, err := r.strCol(tField, rid, 1)
	if err != nil {
		return FieldDef{}, err
	}
	b, err := r.ts.blobAt(ft.col(rid, 2))
	if err != nil {
		return FieldDef{}, fmt.Errorf("field %s: %w", name, err)
	}
	typ, err := readFieldSig(&sigReader{b: b}, r.typeName)
	if err != nil {
		return FieldDef{}, fmt.Errorf("field %s: %w", name, err)
	}
	return FieldDef{Name: name, Flags: uint16(ft.col(rid, 0)), Type: typ}, nil
}

func (r *reader) method(rid uint32, paramArray map[uint32]bool) (MethodDef, error) {
	mt := r.tbl(tMethodDef)
	name, err := r.strCol(tMethodDef, rid, 3)
	if err != nil {
		return MethodDef{}, err
	}
	b, err := r.ts.blobAt(mt.col(rid, 4))
	if err != nil {
		return MethodDef{}, fmt.Errorf("method %s: %w", name, err)
	}
	sig, err := readMethodSig(&sigReader{b: b}, r.typeName, 0)
	if err != nil {
		return MethodDef{}, fmt.Errorf("method %s: %w", name, err)
	}
	m := MethodDef{
		Name:          name,
		ImplFlags:     uint16(mt.col(rid, 1)),
		Flags:         uint16(mt.col(rid, 2)),
		ReturnType:    sig.ret,
		GenericParams: sig.genericParams,
		HasThis:       sig.hasThis,
		VarArg:        sig.varArg,
		Parameters:    make([]ParamDef, len(sig.params)),
	}
	for i, p := range sig.params {
		m.Parameters[i].Type = p
	}

	start, end, err := r.listRange(tMethodDef, rid, 5, r.listTarget(tParamPtr, tParam))
	if err != nil {
		return MethodDef{}, fmt.Errorf("method %s: %w", name, err)
	}
	pt := r.tbl(tParam)
	for i := start; i < end; i++ {
		prid, err := r.physical(tParamPtr, tParam, i)
		if err != nil {
			return MethodDef{}, fmt.Errorf("method %s: %w", name, err)
		}
		seq := pt.col(prid, 1)
		if seq == 0 || int(seq) > len(m.Parameters) {
			continue
		}
		p := &m.Parameters[seq-1]
		if p.Name, err = r.strCol(tParam, prid, 2); err != nil {
			return MethodDef{}, fmt.Errorf("method %s: %w", name, err)
		}
		flags := pt.col(prid, 0)
		p.In = flags&paramIn != 0
		p.Out = flags&paramOut != 0
		p.Optional = flags&(paramOptional|paramHasDefault) != 0
		p.ParamArray = paramArray[prid]
	}
	return m, nil
}

// paramArrayParams returns the Param rows that carry System.ParamArrayAttribute.
func (r *reader) paramArrayParams() (map[uint32]bool, error) {
	ca := r.tbl(tCustomAttribute)
	if ca.rows == 0 || r.tbl(tParam).rows == 0 {
		return nil, nil
	}
	var methodOwner []uint32
	isParamArrayType := func(codedClass uint32) (bool, error) {
		t, rid := cMemberRefParent.decode(codedClass)
		switch t {
		case tTypeRef:
			name, err := r.typeRefName(rid)
			return name == "System.ParamArrayAttribute", err
		case tTypeDef:
			if err := r.checkRid(tTypeDef, rid); err != nil {
				return false, err
			}
			return r.typeDefNames[rid].full == "System.ParamArrayAttribute", nil
		}
		return false, nil
	}
	ctorCache := map[uint32]bool{}
	out := map[uint32]bool{}
	mr := r.tbl(tMemberRef)
	for i := uint32(1); i <= ca.rows; i++ {
		pt, prid := cHasCustomAttribute.decode(ca.col(i, 0))
		if pt != tParam {
			continue
		}
		ctor := ca.col(i, 1)
		match, cached := ctorCache[ctor]
		if !cached {
			t, rid := cCustomAttributeType.decode(ctor)
			switch t {
			case tMemberRef:
				if err := r.checkRid(tMemberRef, rid); err != nil {
					return nil, fmt.Errorf("CustomAttribute row %d: %w", i, err)
				}
				m, err := isParamArrayType(mr.col(rid, 0))
				if err != nil {
					return nil, fmt.Errorf("CustomAttribute row %d: %w", i, err)
				}
				match = m
			case tMethodDef:
				if err := r.checkRid(tMethodDef, rid); err != nil {
					return nil, fmt.Errorf("CustomAttribute row %d: %w", i, err)
				}
				if methodOwner == nil {
					var err error
					if methodOwner, err = r.methodOwners(); err != nil {
						return nil, err
					}
				}
				if owner := methodOwner[rid]; owner != 0 {
					match = r.typeDefNames[owner].full == "System.ParamArrayAttribute"
				}
			default:
				return nil, fmt.Errorf("metadata: CustomAttribute row %d has invalid constructor %#x", i, ctor)
			}
			ctorCache[ctor] = match
		}
		if match {
			if err := r.checkRid(tParam, prid); err != nil {
				return nil, fmt.Errorf("CustomAttribute row %d: %w", i, err)
			}
			out[prid] = true
		}
	}
	return out, nil
}

func (r *reader) methodOwners() ([]uint32, error) {
	td := r.tbl(tTypeDef)
	owners := make([]uint32, r.tbl(tMethodDef).rows+1)
	methodList := r.listTarget(tMethodPtr, tMethodDef)
	for rid := uint32(1); rid <= td.rows; rid++ {
		start, end, err := r.listRange(tTypeDef, rid, 5, methodList)
		if err != nil {
			return nil, err
		}
		for i := start; i < end; i++ {
			mrid, err := r.physical(tMethodPtr, tMethodDef, i)
			if err != nil {
				return nil, err
			}
			owners[mrid] = rid
		}
	}
	return owners, nil
}

func (r *reader) exportedTypes() ([]string, error) {
	et := r.tbl(tExportedType)
	if et.rows == 0 {
		return nil, nil
	}
	names := make([]string, et.rows+1)
	state := make([]uint8, et.rows+1)
	var resolve func(rid uint32) (string, error)
	resolve = func(rid uint32) (string, error) {
		switch state[rid] {
		case stateDone:
			return names[rid], nil
		case stateBusy:
			return "", fmt.Errorf("metadata: cyclic ExportedType chain at row %d", rid)
		}
		state[rid] = stateBusy
		name, err := r.strCol(tExportedType, rid, 2)
		if err != nil {
			return "", err
		}
		ns, err := r.strCol(tExportedType, rid, 3)
		if err != nil {
			return "", err
		}
		full := joinName(ns, name)
		if t, outer := cImplementation.decode(et.col(rid, 4)); t == tExportedType {
			if err := r.checkRid(tExportedType, outer); err != nil {
				return "", fmt.Errorf("ExportedType row %d: %w", rid, err)
			}
			o, err := resolve(outer)
			if err != nil {
				return "", err
			}
			full = o + "+" + name
		}
		names[rid] = full
		state[rid] = stateDone
		return full, nil
	}
	out := make([]string, 0, et.rows)
	for rid := uint32(1); rid <= et.rows; rid++ {
		n, err := resolve(rid)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}
