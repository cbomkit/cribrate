package metadata

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Element types, ECMA-335 II.23.1.16.
const (
	elemEnd         = 0x00
	elemVoid        = 0x01
	elemBoolean     = 0x02
	elemChar        = 0x03
	elemI1          = 0x04
	elemU1          = 0x05
	elemI2          = 0x06
	elemU2          = 0x07
	elemI4          = 0x08
	elemU4          = 0x09
	elemI8          = 0x0a
	elemU8          = 0x0b
	elemR4          = 0x0c
	elemR8          = 0x0d
	elemString      = 0x0e
	elemPtr         = 0x0f
	elemByRef       = 0x10
	elemValueType   = 0x11
	elemClass       = 0x12
	elemVar         = 0x13
	elemArray       = 0x14
	elemGenericInst = 0x15
	elemTypedByRef  = 0x16
	elemI           = 0x18
	elemU           = 0x19
	elemFnPtr       = 0x1b
	elemObject      = 0x1c
	elemSZArray     = 0x1d
	elemMVar        = 0x1e
	elemCModReqd    = 0x1f
	elemCModOpt     = 0x20
	elemSentinel    = 0x41
	elemPinned      = 0x45
)

// Signature calling-convention bits, ECMA-335 II.23.2.1-3.
const (
	sigHasThis   = 0x20
	sigGeneric   = 0x10
	sigVarArg    = 0x05
	sigField     = 0x06
	sigUnmanaged = 0x09 // function pointers: delegate* unmanaged[...]
	sigKindMask  = 0x0f
)

const (
	maxSignatureDepth = 64
	maxArrayRank      = 32
)

var primitiveNames = map[byte]string{
	elemVoid:       "System.Void",
	elemBoolean:    "System.Boolean",
	elemChar:       "System.Char",
	elemI1:         "System.SByte",
	elemU1:         "System.Byte",
	elemI2:         "System.Int16",
	elemU2:         "System.UInt16",
	elemI4:         "System.Int32",
	elemU4:         "System.UInt32",
	elemI8:         "System.Int64",
	elemU8:         "System.UInt64",
	elemR4:         "System.Single",
	elemR8:         "System.Double",
	elemString:     "System.String",
	elemTypedByRef: "System.TypedReference",
	elemI:          "System.IntPtr",
	elemU:          "System.UIntPtr",
	elemObject:     "System.Object",
}

var errTruncatedSignature = errors.New("metadata: truncated signature")

// decodeCompressedUint decodes an unsigned compressed integer (II.23.2) and
// returns the value and the number of bytes consumed.
func decodeCompressedUint(b []byte) (uint32, int, error) {
	if len(b) == 0 {
		return 0, 0, errTruncatedSignature
	}
	b0 := b[0]
	switch {
	case b0&0x80 == 0:
		return uint32(b0), 1, nil
	case b0&0xc0 == 0x80:
		if len(b) < 2 {
			return 0, 0, errTruncatedSignature
		}
		return uint32(b0&0x3f)<<8 | uint32(b[1]), 2, nil
	case b0&0xe0 == 0xc0:
		if len(b) < 4 {
			return 0, 0, errTruncatedSignature
		}
		return uint32(b0&0x1f)<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), 4, nil
	default:
		return 0, 0, fmt.Errorf("metadata: invalid compressed integer lead byte %#x", b0)
	}
}

// decodeCompressedInt decodes a signed compressed integer: the sign bit is
// rotated into bit 0 of the unsigned encoding (II.23.2).
func decodeCompressedInt(b []byte) (int32, int, error) {
	u, n, err := decodeCompressedUint(b)
	if err != nil {
		return 0, 0, err
	}
	v := int32(u >> 1)
	if u&1 != 0 {
		switch n {
		case 1:
			v -= 0x40
		case 2:
			v -= 0x2000
		default:
			v -= 0x10000000
		}
	}
	return v, n, nil
}

type sigReader struct {
	b   []byte
	pos int
}

func (s *sigReader) readByte() (byte, error) {
	if s.pos >= len(s.b) {
		return 0, errTruncatedSignature
	}
	c := s.b[s.pos]
	s.pos++
	return c, nil
}

func (s *sigReader) peekByte() (byte, error) {
	if s.pos >= len(s.b) {
		return 0, errTruncatedSignature
	}
	return s.b[s.pos], nil
}

func (s *sigReader) readUint() (uint32, error) {
	v, n, err := decodeCompressedUint(s.b[s.pos:])
	s.pos += n
	return v, err
}

func (s *sigReader) readInt() (int32, error) {
	v, n, err := decodeCompressedInt(s.b[s.pos:])
	s.pos += n
	return v, err
}

func (s *sigReader) remaining() int { return len(s.b) - s.pos }

// typeNamer renders a TypeDefOrRefOrSpecEncoded token (II.23.2.8).
type typeNamer func(coded uint32, depth int) (string, error)

func readType(s *sigReader, name typeNamer, depth int) (string, error) {
	if depth > maxSignatureDepth {
		return "", errors.New("metadata: signature nesting too deep")
	}
	et, err := s.readByte()
	if err != nil {
		return "", err
	}
	if p, ok := primitiveNames[et]; ok {
		return p, nil
	}
	switch et {
	case elemPtr, elemByRef, elemSZArray:
		elem, err := readType(s, name, depth+1)
		if err != nil {
			return "", err
		}
		switch et {
		case elemPtr:
			return elem + "*", nil
		case elemByRef:
			return elem + "&", nil
		default:
			return elem + "[]", nil
		}
	case elemValueType, elemClass:
		tok, err := s.readUint()
		if err != nil {
			return "", err
		}
		return name(tok, depth+1)
	case elemVar, elemMVar:
		n, err := s.readUint()
		if err != nil {
			return "", err
		}
		if et == elemVar {
			return "!" + strconv.FormatUint(uint64(n), 10), nil
		}
		return "!!" + strconv.FormatUint(uint64(n), 10), nil
	case elemArray:
		elem, err := readType(s, name, depth+1)
		if err != nil {
			return "", err
		}
		rank, err := readArrayShape(s)
		if err != nil {
			return "", err
		}
		return elem + "[" + strings.Repeat(",", int(rank)-1) + "]", nil
	case elemGenericInst:
		kind, err := s.readByte()
		if err != nil {
			return "", err
		}
		if kind != elemClass && kind != elemValueType {
			return "", fmt.Errorf("metadata: GENERICINST of element type %#x", kind)
		}
		tok, err := s.readUint()
		if err != nil {
			return "", err
		}
		count, err := s.readUint()
		if err != nil {
			return "", err
		}
		if int64(count) > int64(s.remaining()) {
			return "", errTruncatedSignature
		}
		for i := uint32(0); i < count; i++ {
			if _, err := readType(s, name, depth+1); err != nil {
				return "", err
			}
		}
		return name(tok, depth+1)
	case elemFnPtr:
		if _, err := readMethodSig(s, name, depth+1); err != nil {
			return "", err
		}
		return "method*", nil
	case elemCModReqd, elemCModOpt:
		if _, err := s.readUint(); err != nil {
			return "", err
		}
		return readType(s, name, depth+1)
	case elemPinned, elemSentinel:
		return readType(s, name, depth+1)
	default:
		return "", fmt.Errorf("metadata: unsupported element type %#x in signature", et)
	}
}

func readArrayShape(s *sigReader) (uint32, error) {
	rank, err := s.readUint()
	if err != nil {
		return 0, err
	}
	if rank == 0 || rank > maxArrayRank {
		return 0, fmt.Errorf("metadata: invalid array rank %d", rank)
	}
	numSizes, err := s.readUint()
	if err != nil {
		return 0, err
	}
	if numSizes > rank {
		return 0, fmt.Errorf("metadata: array shape has %d sizes for rank %d", numSizes, rank)
	}
	for i := uint32(0); i < numSizes; i++ {
		if _, err := s.readUint(); err != nil {
			return 0, err
		}
	}
	numLoBounds, err := s.readUint()
	if err != nil {
		return 0, err
	}
	if numLoBounds > rank {
		return 0, fmt.Errorf("metadata: array shape has %d lower bounds for rank %d", numLoBounds, rank)
	}
	for i := uint32(0); i < numLoBounds; i++ {
		if _, err := s.readInt(); err != nil {
			return 0, err
		}
	}
	return rank, nil
}

type methodSig struct {
	hasThis       bool
	varArg        bool
	genericParams int
	ret           string
	params        []string
}

func readMethodSig(s *sigReader, name typeNamer, depth int) (methodSig, error) {
	var m methodSig
	if depth > maxSignatureDepth {
		return m, errors.New("metadata: signature nesting too deep")
	}
	cc, err := s.readByte()
	if err != nil {
		return m, err
	}
	if kind := cc & sigKindMask; kind > sigVarArg && kind != sigUnmanaged {
		return m, fmt.Errorf("metadata: not a method signature (calling convention %#x)", cc)
	}
	m.hasThis = cc&sigHasThis != 0
	m.varArg = cc&sigKindMask == sigVarArg
	if cc&sigGeneric != 0 {
		n, err := s.readUint()
		if err != nil {
			return m, err
		}
		m.genericParams = int(n)
	}
	count, err := s.readUint()
	if err != nil {
		return m, err
	}
	if int64(count) > int64(s.remaining()) {
		return m, errTruncatedSignature
	}
	if m.ret, err = readType(s, name, depth+1); err != nil {
		return m, err
	}
	m.params = make([]string, 0, count)
	for i := uint32(0); i < count; i++ {
		// A SENTINEL separates fixed from variable arguments in vararg call sites.
		if c, err := s.peekByte(); err == nil && c == elemSentinel {
			s.pos++
		}
		p, err := readType(s, name, depth+1)
		if err != nil {
			return m, err
		}
		m.params = append(m.params, p)
	}
	return m, nil
}

func readFieldSig(s *sigReader, name typeNamer) (string, error) {
	cc, err := s.readByte()
	if err != nil {
		return "", err
	}
	if cc&sigKindMask != sigField {
		return "", fmt.Errorf("metadata: not a field signature (calling convention %#x)", cc)
	}
	return readType(s, name, 1)
}
