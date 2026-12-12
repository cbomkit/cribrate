package metadata

import (
	"encoding/binary"
	"fmt"
	"strings"
)

type peSection struct {
	va, virtualSize, rawSize, rawPtr uint32
}

type peImage struct {
	data     []byte
	sections []peSection
}

// cliMetadata locates the CLI metadata root (the "BSJB" blob) of a PE image.
func cliMetadata(data []byte) ([]byte, error) {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return nil, fmt.Errorf("metadata: not a PE image (missing MZ header)")
	}
	lfanew := uint64(binary.LittleEndian.Uint32(data[0x3C:]))
	if lfanew+24 > uint64(len(data)) || string(data[lfanew:lfanew+4]) != "PE\x00\x00" {
		return nil, fmt.Errorf("metadata: not a PE image (missing PE signature)")
	}
	coff := lfanew + 4
	numSections := uint64(binary.LittleEndian.Uint16(data[coff+2:]))
	optSize := uint64(binary.LittleEndian.Uint16(data[coff+16:]))
	opt := coff + 20
	if opt+optSize > uint64(len(data)) || optSize < 2 {
		return nil, fmt.Errorf("metadata: truncated PE optional header")
	}
	var dirs uint64
	switch magic := binary.LittleEndian.Uint16(data[opt:]); magic {
	case 0x10b:
		dirs = 96
	case 0x20b:
		dirs = 112
	default:
		return nil, fmt.Errorf("metadata: unknown PE optional header magic %#x", magic)
	}
	if dirs > optSize {
		return nil, fmt.Errorf("metadata: truncated PE optional header")
	}
	numDirs := uint64(binary.LittleEndian.Uint32(data[opt+dirs-4:]))
	const comDescriptor = 14
	if numDirs <= comDescriptor || dirs+(comDescriptor+1)*8 > optSize {
		return nil, ErrNotDotNet
	}
	cliRVA := binary.LittleEndian.Uint32(data[opt+dirs+comDescriptor*8:])
	cliSize := binary.LittleEndian.Uint32(data[opt+dirs+comDescriptor*8+4:])
	if cliRVA == 0 || cliSize == 0 {
		return nil, ErrNotDotNet
	}

	img := &peImage{data: data}
	sec := opt + optSize
	if sec+numSections*40 > uint64(len(data)) {
		return nil, fmt.Errorf("metadata: truncated PE section table")
	}
	for i := uint64(0); i < numSections; i++ {
		h := data[sec+i*40:]
		img.sections = append(img.sections, peSection{
			virtualSize: binary.LittleEndian.Uint32(h[8:]),
			va:          binary.LittleEndian.Uint32(h[12:]),
			rawSize:     binary.LittleEndian.Uint32(h[16:]),
			rawPtr:      binary.LittleEndian.Uint32(h[20:]),
		})
	}

	const cliHeaderMin = 16
	if cliSize < cliHeaderMin {
		return nil, fmt.Errorf("metadata: CLI header too small (%d bytes)", cliSize)
	}
	cli, err := img.slice(cliRVA, cliHeaderMin)
	if err != nil {
		return nil, fmt.Errorf("metadata: CLI header: %w", err)
	}
	mdRVA := binary.LittleEndian.Uint32(cli[8:])
	mdSize := binary.LittleEndian.Uint32(cli[12:])
	if mdRVA == 0 || mdSize == 0 {
		return nil, fmt.Errorf("metadata: CLI header has no metadata directory")
	}
	md, err := img.slice(mdRVA, mdSize)
	if err != nil {
		return nil, fmt.Errorf("metadata: metadata root: %w", err)
	}
	return md, nil
}

func (p *peImage) slice(rva, size uint32) ([]byte, error) {
	for _, s := range p.sections {
		span := s.virtualSize
		if span == 0 {
			span = s.rawSize
		}
		if rva < s.va || uint64(rva-s.va) >= uint64(span) {
			continue
		}
		off := uint64(rva - s.va)
		if off+uint64(size) > uint64(s.rawSize) {
			return nil, fmt.Errorf("RVA %#x+%#x is not backed by file data", rva, size)
		}
		start := uint64(s.rawPtr) + off
		end := start + uint64(size)
		if end > uint64(len(p.data)) {
			return nil, fmt.Errorf("RVA %#x+%#x lies beyond end of file", rva, size)
		}
		return p.data[start:end], nil
	}
	return nil, fmt.Errorf("RVA %#x is not inside any section", rva)
}

type metadataStreams struct {
	tables       []byte
	uncompressed bool // "#-" tables stream
	forceLarge   bool // "#JTD" present: every index column is 4 bytes
	strings      []byte
	blob         []byte
	haveStrings  bool
	haveBlob     bool
}

func parseMetadataRoot(md []byte) (*metadataStreams, error) {
	if len(md) < 20 || binary.LittleEndian.Uint32(md) != 0x424A5342 {
		return nil, fmt.Errorf("metadata: invalid metadata root signature")
	}
	verLen := uint64(binary.LittleEndian.Uint32(md[12:]))
	p := 16 + verLen
	if p+4 > uint64(len(md)) {
		return nil, fmt.Errorf("metadata: truncated metadata root")
	}
	count := int(binary.LittleEndian.Uint16(md[p+2:]))
	p += 4
	s := &metadataStreams{}
	haveTables := false
	for i := 0; i < count; i++ {
		if p+8 > uint64(len(md)) {
			return nil, fmt.Errorf("metadata: truncated stream header %d", i)
		}
		off := uint64(binary.LittleEndian.Uint32(md[p:]))
		size := uint64(binary.LittleEndian.Uint32(md[p+4:]))
		p += 8
		nameEnd := -1
		for j := uint64(0); j < 32 && p+j < uint64(len(md)); j++ {
			if md[p+j] == 0 {
				nameEnd = int(j)
				break
			}
		}
		if nameEnd < 0 {
			return nil, fmt.Errorf("metadata: invalid name in stream header %d", i)
		}
		name := string(md[p : p+uint64(nameEnd)])
		p += (uint64(nameEnd) + 1 + 3) &^ 3
		if off+size > uint64(len(md)) {
			return nil, fmt.Errorf("metadata: stream %q extends beyond metadata", name)
		}
		body := md[off : off+size]
		switch {
		case name == "#~" || name == "#-":
			if !haveTables {
				haveTables = true
				s.tables = body
				s.uncompressed = name == "#-"
			}
		case strings.EqualFold(name, "#Strings"):
			if !s.haveStrings {
				s.haveStrings = true
				s.strings = body
			}
		case strings.EqualFold(name, "#Blob"):
			if !s.haveBlob {
				s.haveBlob = true
				s.blob = body
			}
		case strings.EqualFold(name, "#JTD"):
			s.forceLarge = true
		}
	}
	if !haveTables {
		return nil, fmt.Errorf("metadata: missing #~ tables stream")
	}
	return s, nil
}
