package cpp

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/cbomkit/cribrate/internal/coverage"
)

var (
	functionCall = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*\(`)
	annotation   = regexp.MustCompile(`\b(?:extern|__owur|__NDK_FPABI__|ossl_noreturn|OSSL_CRYPTO_ALLOC|OSSL_DEPRECATEDIN_[0-9_]+)\b|\bOSSL_DEPRECATEDIN_[0-9_]+FOR\s*\([^)]*\)`)
	callback     = regexp.MustCompile(`\(\s*(\*+)\s*\w*\s*\)\s*\(`)
	lastName     = regexp.MustCompile(`[A-Za-z_]\w*$`)
)

// Inspect prototypes, not uses of an exported name inside an inline function.
// The only body whose contents we need is extern "C" { ... }.
func (c *collector) declarations(header, code string) error {
	if strings.Contains(code, "/*") || strings.Contains(code, "{-") {
		return fmt.Errorf("unterminated comment or template block")
	}
	start, braces := 0, 0
	for index, ch := range code {
		switch ch {
		case '{':
			if braces != 0 || strings.TrimSpace(code[start:index]) != "extern" {
				braces++
			}
		case '}':
			if braces > 0 {
				braces--
			} else if err := c.prototype(header, code[start:index], false); err != nil {
				return err
			}
		case ';':
			if braces == 0 {
				if err := c.prototype(header, code[start:index], true); err != nil {
					return err
				}
			}
		default:
			continue
		}
		start = index + 1
	}
	if braces != 0 {
		return fmt.Errorf("unclosed declaration body")
	}
	return c.prototype(header, code[start:], false)
}

func (c *collector) prototype(header, declaration string, terminated bool) error {
	for _, call := range functionCall.FindAllStringSubmatchIndex(declaration, -1) {
		name := declaration[call[2]:call[3]]
		if strings.HasPrefix(name, "DECLARE_") || strings.HasPrefix(name, "DEFINE_") {
			return fmt.Errorf("unsupported declaration macro %s", name)
		}
		if _, ok := c.exports[name]; !ok {
			continue
		}
		prefix := annotation.ReplaceAllString(declaration[:call[0]], "")
		prefix = strings.Join(strings.Fields(prefix), " ")
		if strings.HasPrefix(prefix, "typedef ") || strings.HasPrefix(prefix, "static ") {
			return nil
		}
		if !terminated || prefix == "" {
			return fmt.Errorf("incomplete declaration of %s", name)
		}
		args, suffix, err := arguments(declaration[call[1]:])
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		// In int (*get_cb(void))(int, int), only the first list binds
		// arguments to get_cb. The second belongs to the returned callback.
		if strings.HasSuffix(prefix, "(*") && strings.HasPrefix(suffix, ")") {
			prefix += suffix
		} else if suffix != "" && !strings.HasPrefix(suffix, "ossl_bio__attr__") &&
			!strings.HasPrefix(suffix, "__bio_h__attr__") && !strings.HasPrefix(suffix, "__attribute__") {
			return fmt.Errorf("unexpected declaration suffix for %s: %s", name, suffix)
		}
		result, err := declaredType(prefix, false)
		if err != nil {
			return fmt.Errorf("%s return type: %w", name, err)
		}
		member := coverage.Member{Name: name, ReturnType: result, Parameters: []string{}}
		for i, arg := range args {
			if arg == "..." && i == len(args)-1 {
				member.Variadic = true
				continue
			}
			if arg == "void" || arg == "..." {
				return fmt.Errorf("invalid parameter %q in %s", arg, name)
			}
			typ, err := declaredType(arg, true)
			if err != nil {
				return fmt.Errorf("%s parameter %d: %w", name, i+1, err)
			}
			member.Parameters = append(member.Parameters, typ)
		}
		return c.add(header, member)
	}
	return nil
}

// arguments starts after the opening '(' and returns the text following its
// matching ')'. Commas in callback prototypes and array bounds are nested.
func arguments(text string) ([]string, string, error) {
	var args []string
	var stack []rune
	start := 0
	for i, ch := range text {
		switch ch {
		case '(':
			stack = append(stack, ')')
		case '[':
			stack = append(stack, ']')
		case ')', ']':
			if n := len(stack); n != 0 {
				if stack[n-1] != ch {
					return nil, "", fmt.Errorf("unbalanced parameter list")
				}
				stack = stack[:n-1]
				continue
			}
			if ch == ']' {
				return nil, "", fmt.Errorf("unexpected ']'")
			}
			arg := strings.TrimSpace(text[start:i])
			if len(args) > 0 || arg != "" && arg != "void" {
				args = append(args, arg)
			}
			return args, strings.TrimSpace(text[i+1:]), nil
		case ',':
			if len(stack) == 0 {
				args = append(args, strings.TrimSpace(text[start:i]))
				start = i + 1
			}
		}
	}
	return nil, "", fmt.Errorf("unterminated parameter list")
}

// Remove declarator names while retaining the source spelling of types,
// including pointer depth, qualifiers, array bounds and function pointers.
func declaredType(text string, parameter bool) (string, error) {
	text = strings.Join(strings.Fields(text), " ")
	if loc := callback.FindStringSubmatchIndex(text); loc != nil {
		args, suffix, err := arguments(text[loc[1]:])
		if err != nil || suffix != "" {
			return "", fmt.Errorf("invalid callback %q", text)
		}
		for i, arg := range args {
			if arg == "..." && i == len(args)-1 {
				continue
			}
			args[i], err = declaredType(arg, true)
			if err != nil {
				return "", err
			}
		}
		if len(args) == 0 {
			args = []string{"void"}
		}
		return strings.TrimSpace(text[:loc[0]]) + " (" + text[loc[2]:loc[3]] + ")(" + strings.Join(args, ", ") + ")", nil
	}
	base, array, hasArray := strings.Cut(text, "[")
	base = strings.TrimSpace(base)
	if parameter {
		if name := lastName.FindString(base); name != "" {
			before := strings.TrimSpace(strings.TrimSuffix(base, name))
			switch name {
			case "const", "volatile", "restrict", "signed", "unsigned", "short", "int", "long", "char", "float", "double":
			default:
				switch before {
				case "", "const", "volatile", "struct", "enum", "union", "const struct":
				default:
					base = before
				}
			}
		}
	}
	if base == "" || strings.ContainsAny(base, ",;={}.") || strings.Count(base, "(") != strings.Count(base, ")") {
		return "", fmt.Errorf("invalid C type %q", text)
	}
	if hasArray {
		base += " [" + array
	}
	return base, nil
}
