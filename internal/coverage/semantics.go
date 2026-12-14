package coverage

import (
	"regexp"
	"strings"
)

// Semantics mirrors how a detector language module compares rule signatures with
// calls. The zero-value language falls back to Java's nominal, hierarchy-aware matching.
type Semantics struct {
	Language string `json:"language"`
	// GlobalOwner is the detector's spelling for calls to free functions.
	GlobalOwner string `json:"globalOwner,omitempty"`
	// ArityOnly means the detector cannot establish argument types.
	ArityOnly bool `json:"arityOnly,omitempty"`
	// OwnerHierarchy lets a non-exact rule owner match subtypes.
	OwnerHierarchy bool `json:"ownerHierarchy"`
	// ReceiverScope restricts receiver follow-up rules: "owner" keeps the parent's matched
	// owners, "result" keeps the parent's produced types, and "" leaves them unrestricted.
	ReceiverScope string `json:"receiverScope,omitempty"`
	// ParameterScope restricts parameter follow-up rules to types of the parameter.
	ParameterScope bool `json:"parameterScope"`
	// Normalization names a canonicalization applied to both sides before comparison.
	Normalization string `json:"normalization,omitempty"`
	// PrefixWildcards treats a trailing ".*" as a qualified-name prefix.
	PrefixWildcards bool `json:"prefixWildcards"`
	// NarrowArguments accepts a rule parameter narrower than the declaration as compatible.
	NarrowArguments bool `json:"narrowArguments"`
	// UnrelatedArguments is "review" when the detector accepts unresolved values for
	// parameters of a different declared type, or "reject" when it refuses them.
	UnrelatedArguments string `json:"unrelatedArguments"`
	// NamedBinding binds keyword rule parameters by declared parameter name.
	NamedBinding bool `json:"namedBinding"`
	// NamedArity bounds a keyword-bound call's argument count by the rule's parameters.
	NamedArity bool `json:"namedArity"`
	// ClassCallConstructors reaches a constructor through Module.ClassName(...) calls.
	ClassCallConstructors bool `json:"classCallConstructors"`
	// FunctionResultOwners lets a function's qualified name stand for its result type.
	FunctionResultOwners bool `json:"functionResultOwners"`
	// ModuleFactoryArguments lets a parameter name the module producing its value.
	ModuleFactoryArguments bool `json:"moduleFactoryArguments,omitempty"`
	// FieldConstructors matches literal constructors by any named field.
	FieldConstructors bool `json:"fieldConstructors"`
	// AnyTypes always satisfy a rule parameter.
	AnyTypes []string `json:"anyTypes,omitempty"`
}

// SemanticsFor selects matching behavior from the inventory language.
func SemanticsFor(language string) Semantics {
	switch language {
	case "python":
		return Semantics{
			Language: language, PrefixWildcards: true, NarrowArguments: true, UnrelatedArguments: "review",
			NamedBinding: true, ClassCallConstructors: true, FunctionResultOwners: true,
			ModuleFactoryArguments: true, AnyTypes: []string{"typing.Any"},
		}
	case "go":
		return Semantics{Language: language, Normalization: "go-package-name", UnrelatedArguments: "review", FieldConstructors: true, AnyTypes: []string{"any", "interface{}"}}
	case "cpp":
		return Semantics{Language: language, GlobalOwner: "<global>", ArityOnly: true, UnrelatedArguments: "review"}
	case "csharp":
		return Semantics{
			Language: language, ReceiverScope: "result", ParameterScope: true, Normalization: "csharp-simple-name",
			NarrowArguments: true, UnrelatedArguments: "review", NamedBinding: true, NamedArity: true, AnyTypes: []string{"object"},
		}
	default:
		return Semantics{Language: language, OwnerHierarchy: true, ReceiverScope: "owner", ParameterScope: true, UnrelatedArguments: "reject"}
	}
}

var goImportPath = regexp.MustCompile(`(?:[A-Za-z0-9_.~\-]+/)+`)

// The Go detector compares package names, so import path prefixes are removed.
func normalizeGo(name string) string {
	return goImportPath.ReplaceAllString(name, "")
}

var csharpKeywords = map[string]string{
	"System.Boolean": "bool", "System.Byte": "byte", "System.SByte": "sbyte", "System.Char": "char",
	"System.Int16": "short", "System.UInt16": "ushort", "System.Int32": "int", "System.UInt32": "uint",
	"System.Int64": "long", "System.UInt64": "ulong", "System.Single": "float", "System.Double": "double",
	"System.Decimal": "decimal", "System.String": "string", "System.Object": "object", "System.Void": "void",
	"System.IntPtr": "nint", "System.UIntPtr": "nuint",
}

var csharpQualified = regexp.MustCompile("[A-Za-z_][A-Za-z0-9_]*(?:[.+][A-Za-z_][A-Za-z0-9_]*)*(?:`[0-9]+)?")

// C# rules use source spellings: simple type names and keyword aliases.
func normalizeCSharp(name string) string {
	name = strings.TrimSuffix(name, "&")
	return csharpQualified.ReplaceAllStringFunc(name, func(qualified string) string {
		if keyword, ok := csharpKeywords[qualified]; ok {
			return keyword
		}
		if index := strings.LastIndexAny(qualified, ".+"); index >= 0 {
			qualified = qualified[index+1:]
		}
		if index := strings.IndexByte(qualified, '`'); index >= 0 {
			qualified = qualified[:index]
		}
		return qualified
	})
}

func (s Semantics) normalize(name string) string {
	switch s.Normalization {
	case "go-package-name":
		return normalizeGo(name)
	case "csharp-simple-name":
		return normalizeCSharp(name)
	}
	return name
}

// csharpCategory mirrors the detector's C# argument categories, within which
// values convert implicitly or are indistinguishable without semantic analysis.
func csharpCategory(name string) string {
	switch name {
	case "int", "long", "short", "byte", "uint", "Int32", "Int64", "Int16", "Byte", "UInt32":
		return "integer"
	case "string", "String":
		return "string"
	case "bool", "Boolean":
		return "boolean"
	case "byte[]", "Byte[]", "Span", "ReadOnlySpan", "Memory", "ReadOnlyMemory":
		return "bytes"
	}
	return ""
}

// sameCategory reports values the detector treats as interchangeable arguments.
func (s Semantics) sameCategory(actual, expected string) bool {
	if s.Normalization != "csharp-simple-name" {
		return false
	}
	category := csharpCategory(actual)
	return category != "" && category == csharpCategory(expected)
}

// categoryClash reports arguments the detector definitively rejects: two different
// recognized primitive categories, or a primitive where it expects a known named type.
func (s Semantics) categoryClash(actual, expected string) bool {
	if s.Normalization != "csharp-simple-name" {
		return false
	}
	left, right := csharpCategory(actual), csharpCategory(expected)
	if left != "" && right != "" {
		return left != right
	}
	return left != "" && csharpNamedTypes[expected] || right != "" && csharpNamedTypes[actual]
}

// csharpNamedTypes mirrors the detector's CSharpTypeInference.KNOWN_NAMED_TYPES.
var csharpNamedTypes = map[string]bool{
	"HashAlgorithmName": true, "ITlsInitiator": true, "ITlsAcceptor": true, "DefaultTlsInitiator": true,
	"DefaultTlsAcceptor": true, "SslProtocols": true, "SecurityProtocolType": true, "SecureSocketOptions": true,
	"SslMode": true, "ECCurve": true, "ECParameters": true, "RSAParameters": true, "DSAParameters": true,
	"RSASignaturePadding": true, "RSAEncryptionPadding": true, "RSASignaturePaddingMode": true,
	"RSAEncryptionPaddingMode": true, "PaddingMode": true, "CipherMode": true, "DataProtectionScope": true,
	"MemoryProtectionScope": true, "CngAlgorithm": true, "CngKeyBlobFormat": true, "CngKeyCreationParameters": true,
	"CspParameters": true, "DSASignatureFormat": true, "CngKey": true, "MLKemAlgorithm": true, "MLDsaAlgorithm": true,
	"SlhDsaAlgorithm": true, "CompositeMLDsaAlgorithm": true, "KeyDerivationPrf": true, "ECDiffieHellmanPublicKey": true,
	"X509Certificate2": true, "HashAlgorithm": true, "SymmetricAlgorithm": true, "AsymmetricAlgorithm": true,
	"RandomNumberGenerator": true, "DSA": true, "RSA": true, "ECDsa": true, "ECDiffieHellman": true,
}

// Alternatives splits a union type into its members. Other ecosystems never contain " | ".
func Alternatives(name string) []string {
	if !strings.Contains(name, " | ") {
		return []string{name}
	}
	return strings.Split(name, " | ")
}
