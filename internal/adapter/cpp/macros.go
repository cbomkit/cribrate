package cpp

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/cbomkit/cribrate/internal/coverage"
)

type macro struct {
	header string
	args   []string
	body   string
}

type definitions map[string][]macro

var (
	// Strip quoted strings, comments and the release's Perl
	// template blocks. In particular, never execute a header generator.
	nonCode = regexp.MustCompile(`(?s)"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|/\*.*?\*/|//[^\n]*|\{-.*?-\}`)
	define  = regexp.MustCompile(`^#\s*define\s+(\w+)\(([^)]*)\)\s*(.*)$`)
	word    = regexp.MustCompile(`[A-Za-z_]\w*`)
	paste   = regexp.MustCompile(`\s*##\s*`)
)

func readHeaders(files map[string]string, legacy bool) (map[string]string, definitions) {
	headers, macros := map[string]string{}, definitions{}
	for _, file := range slices.Sorted(maps.Keys(files)) {
		if !strings.HasPrefix(file, headerDir+"/") {
			continue
		}
		header := strings.TrimSuffix(file, ".in")
		if _, exists := headers[header]; exists {
			continue // A configured tree may already contain the generated .h.
		}
		source := strings.ReplaceAll(files[file], "\r\n", "\n")
		source = strings.ReplaceAll(source, "\\\n", "")
		source = nonCode.ReplaceAllString(source, " ")
		var code strings.Builder
		for _, line := range strings.Split(source, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "#") {
				code.WriteString(line)
				code.WriteByte('\n')
				continue
			}
			// A space between the name and '(' denotes an object-like macro.
			match := define.FindStringSubmatch(line)
			if match == nil || match[3] == "" {
				continue
			}
			// In 1.1 only the EXPORT_VAR_AS_FUNCTION branch of this
			// generator declares a function. Skip the variable definition.
			if legacy && match[1] == "DECLARE_ASN1_ITEM" && strings.HasPrefix(match[3], "OPENSSL_EXTERN const ASN1_ITEM ") {
				continue
			}
			m := macro{header: header, body: match[3]}
			if strings.TrimSpace(match[2]) != "" {
				for _, arg := range strings.Split(match[2], ",") {
					m.args = append(m.args, strings.TrimSpace(arg))
				}
			}
			macros[match[1]] = append(macros[match[1]], m)
		}
		headers[header] = code.String()
	}
	return headers, macros
}

// OpenSSL's ASN.1 and PEM generators take simple type/name arguments. Expand
// their actual release definitions (including token pasting), not a fixed list
// of generated names or signatures. STACK_OF and LHASH helpers are inline.
var generator = regexp.MustCompile(`\b(DECLARE_\w+|DEFINE_\w+|PEM_\w+_fnsig)\s*\(([^()]*)\)`)

func (macros definitions) expand(code string, legacy bool) (string, error) {
	for depth := 0; depth < 20; depth++ {
		calls := generator.FindAllStringSubmatchIndex(code, -1)
		if len(calls) == 0 {
			if legacy {
				return unwrapDeprecated(code)
			}
			return code, nil
		}
		var result strings.Builder
		start := 0
		for _, call := range calls {
			result.WriteString(code[start:call[0]])
			start = call[1]
			name := code[call[2]:call[3]]
			if strings.HasPrefix(name, "DEFINE_") && (strings.Contains(name, "STACK_OF") || strings.Contains(name, "LHASH_OF")) {
				result.WriteString(";\n")
				continue
			}
			var args []string
			if text := strings.TrimSpace(code[call[4]:call[5]]); text != "" {
				args = strings.Split(text, ",")
			}
			defs := macros[name]
			if len(defs) != 1 || len(args) != len(defs[0].args) {
				return "", fmt.Errorf("unknown or ambiguous declaration macro %s", name)
			}
			def := defs[0]
			replacement := word.ReplaceAllStringFunc(def.body, func(token string) string {
				if index := slices.Index(def.args, token); index >= 0 {
					return strings.TrimSpace(args[index])
				}
				return token
			})
			result.WriteString(paste.ReplaceAllString(replacement, ""))
			if result.Len() > 8<<20 {
				return "", fmt.Errorf("excessive expansion of declaration macro %s", name)
			}
		}
		result.WriteString(code[start:])
		code = result.String()
	}
	return "", fmt.Errorf("excessive declaration macro nesting")
}

var deprecated = regexp.MustCompile(`\bDEPRECATEDIN_[0-9_]+\s*\(`)

// In 1.1 the macro wraps a whole prototype (including nested callback
// parameters) and supplies its semicolon, rather than annotating the prefix.
func unwrapDeprecated(code string) (string, error) {
	var result strings.Builder
	for {
		loc := deprecated.FindStringIndex(code)
		if loc == nil {
			if result.Len() == 0 {
				return code, nil
			}
			result.WriteString(code)
			return result.String(), nil
		}
		args, rest, err := arguments(code[loc[1]:])
		if err != nil || len(args) != 1 {
			return "", fmt.Errorf("invalid deprecated declaration")
		}
		result.WriteString(code[:loc[0]])
		result.WriteString(args[0])
		result.WriteString(";\n")
		code = rest
	}
}

// A wrapper belongs to its public header, even when it calls a helper in
// another library (e.g. SSL_get_ex_new_index calls CRYPTO_get_ex_new_index).
func headerModule(header string) string {
	switch path.Base(header) {
	case "ssl.h", "ssl2.h", "ssl3.h", "sslerr.h", "sslerr_legacy.h", "tls1.h", "dtls1.h", "srtp.h", "quic.h":
		return libssl
	}
	return libcrypto
}

// Follow calls through other wrappers, including chains defined in different
// headers. A cycle without a path to a live function is not a callable alias.
func (c *collector) aliases(macros definitions, scopes []coverage.Namespace) error {
	type wrapper struct {
		name string
		def  macro
	}
	callers := map[string][]wrapper{}
	reachable := map[string]bool{}
	var pending []string
	for name := range c.exports {
		pending = append(pending, name)
		reachable[name] = true
	}
	for name, defs := range macros {
		if strings.HasPrefix(name, "DECLARE_") || strings.HasPrefix(name, "DEFINE_") ||
			strings.HasPrefix(name, "IMPLEMENT_") || strings.HasPrefix(name, "SKM_DEFINE_") {
			continue
		}
		for _, def := range defs {
			if strings.ContainsAny(def.body, ";{}#") {
				continue
			}
			for _, call := range functionCall.FindAllStringSubmatch(def.body, -1) {
				target := call[1]
				if !slices.Contains(def.args, target) {
					callers[target] = append(callers[target], wrapper{name, def})
				}
			}
		}
	}
	for i := 0; i < len(pending); i++ {
		for _, caller := range callers[pending[i]] {
			name, def := caller.name, caller.def
			if !reachable[name] {
				reachable[name] = true
				pending = append(pending, name)
			}
			if _, exported := c.exports[name]; exported || !coverage.CoversNamespace(coverage.Namespace{Name: def.header}, scopes, "/") {
				continue
			}
			member := coverage.Member{Name: name, Macro: true, ReturnType: "*", Parameters: []string{}}
			for _, arg := range def.args {
				if arg == "..." {
					member.Variadic = true
				} else {
					member.Parameters = append(member.Parameters, "*")
				}
			}
			if err := c.add(def.header, member); err != nil {
				return err
			}
		}
	}
	return nil
}
