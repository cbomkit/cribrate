package coverage

import (
	"reflect"
	"testing"
)

func named(rule Rule, names ...string) Rule {
	for index, name := range names {
		if name == "" {
			continue
		}
		value := name
		optional := false
		if value[0] == '?' {
			value, optional = value[1:], true
		}
		rule.Parameters[index].Name = &value
		rule.Parameters[index].Optional = optional
	}
	rule.NamedParameters = true
	return rule
}

func details(member Member, names ...string) Member {
	member.ParameterDetails = []ParameterDetail{}
	for _, name := range names {
		optional := false
		if name[0] == '?' {
			name, optional = name[1:], true
		}
		member.ParameterDetails = append(member.ParameterDetails, ParameterDetail{Name: name, Optional: optional})
	}
	return member
}

func statuses(t *testing.T, inventory Inventory, rules []Rule, roots ...string) []string {
	t.Helper()
	if inventory.Hierarchy == nil {
		inventory.Hierarchy = map[string][]string{}
	}
	for _, member := range inventory.Members {
		for _, name := range append([]string{member.Owner, member.DeclaredBy, member.ReturnType}, member.Parameters...) {
			for _, alternative := range Alternatives(name) {
				if _, ok := inventory.Hierarchy[alternative]; !ok && alternative != "" {
					inventory.Hierarchy[alternative] = []string{}
				}
			}
		}
	}
	if len(roots) == 0 {
		roots = []string{"root"}
	}
	result := []string{}
	for _, member := range Compare(inventory, Selection{Roots: roots, Rules: rules}) {
		result = append(result, member.Status)
	}
	return result
}

func TestPythonSemantics(t *testing.T) {
	module := "pkg.hashes"
	sha := constructor("pkg.hashes.SHA256")
	sha.ReturnType = "pkg.hashes.SHA256"
	hmac := details(constructor("pkg.hmac.HMAC", "bytes", "pkg.hashes.HashAlgorithm", "typing.Any"), "key", "algorithm", "?backend")
	generate := withMember(method("pkg.ec", "generate_private_key", "pkg.ec.EllipticCurve"), func(m *Member) {
		m.Kind, m.Static, m.ReturnType = "function", true, "pkg.ec.EllipticCurvePrivateKey"
	})
	sign := method("pkg.ec.EllipticCurvePrivateKey", "sign", "bytes", "pkg.ec.ECDSA")
	inventory := Inventory{Language: "python", Members: []Member{sha, hmac, generate, sign}, Hierarchy: map[string][]string{"pkg.hashes.SHA256": {"pkg.hashes.HashAlgorithm"}}}

	// Constructors are called as Module.Class(...), with ".*" prefix wildcards for arguments.
	rules := []Rule{
		declaration("sha", module, "SHA256"),
		declaration("hmac", "pkg.hmac", "HMAC", "*", "pkg.hashes.*"),
		withRule(declaration("generate", "pkg.ec", "generate_private_key", "*"), func(r *Rule) { r.Children = []string{"sign"} }),
		declaration("sign", "pkg.ec.generate_private_key", "sign", "*", "pkg.ec.*"),
	}
	got := statuses(t, inventory, rules, "sha", "hmac", "generate")
	if want := []string{"direct", "contextual", "direct", "direct"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	// Aliases expose the same class under a re-exported name.
	inventory.Aliases = map[string]string{"pkg.SHA256": "pkg.hashes.SHA256"}
	if got := statuses(t, inventory, []Rule{declaration("root", "pkg", "SHA256")}); !reflect.DeepEqual(got, []string{"missing", "missing", "direct", "missing"}) {
		t.Fatalf("alias constructor: %v", got)
	}
}

func TestPythonNamedBinding(t *testing.T) {
	wrap := withMember(details(method("pkg.keywrap", "aes_key_wrap", "bytes", "bytes", "typing.Any"), "wrapping_key", "key_to_wrap", "?backend"), func(m *Member) { m.Kind, m.Static, m.ReturnType = "function", true, "bytes" })
	inventory := Inventory{Language: "python", Members: []Member{wrap}}
	rule := named(declaration("root", "pkg.keywrap", "aes_key_wrap", "bytes"), "?wrapping_key")
	if got := statuses(t, inventory, []Rule{rule}); got[0] != "direct" {
		t.Fatalf("keyword binding: %v", got)
	}

	// Positional rules still respect required and optional arity.
	if got := statuses(t, inventory, []Rule{declaration("root", "pkg.keywrap", "aes_key_wrap", "bytes")}); got[0] != "missing" {
		t.Fatalf("too few arguments matched: %v", got)
	}
	if got := statuses(t, inventory, []Rule{declaration("root", "pkg.keywrap", "aes_key_wrap", "bytes", "bytes")}); got[0] != "direct" {
		t.Fatalf("optional parameter omitted: %v", got)
	}

	// Unresolved Python arguments make incompatible annotations uncertain rather than missing.
	if got := statuses(t, inventory, []Rule{declaration("root", "pkg.keywrap", "aes_key_wrap", "int", "bytes")}); got[0] != "review" {
		t.Fatalf("unrelated annotation: %v", got)
	}
}

func TestPythonKeywordArguments(t *testing.T) {
	closed := details(method("pkg", "generate", "str", "bytes"), "curve", "?seed")
	for index := range closed.ParameterDetails {
		closed.ParameterDetails[index].KeywordOnly = true
	}
	open := method("pkg", "generate")
	open.VariadicKeywords = true
	mixed := details(method("pkg", "generate", "str"), "curve")
	mixed.VariadicKeywords = true
	curve := named(declaration("root", "pkg", "generate", "str"), "curve")
	other := named(declaration("root", "pkg", "generate", "str"), "other")
	positional := declaration("root", "pkg", "generate", "str")
	zero := declaration("root", "pkg", "generate")
	anyArgs := withRule(zero, func(rule *Rule) { rule.ArgumentMode = "any" })

	for _, test := range []struct {
		name   string
		member Member
		rule   Rule
		want   string
	}{
		{"known keyword", closed, curve, "direct"},
		{"undeclared keyword", closed, other, "missing"},
		{"required keyword omitted", closed, zero, "missing"},
		{"keyword only", closed, positional, "missing"},
		{"open keyword", open, curve, "review"},
		{"open does not accept positional", open, positional, "missing"},
		{"open is not zero arity", open, zero, "review"},
		{"unrestricted rule", open, anyArgs, "direct"},
		{"explicit before open", mixed, curve, "direct"},
		{"unknown cannot bind by position", mixed, other, "review"},
	} {
		t.Run(test.name, func(t *testing.T) {
			inventory := Inventory{Language: "python", Members: []Member{test.member}}
			if got := statuses(t, inventory, []Rule{test.rule}); got[0] != test.want {
				t.Fatalf("got %s, want %s", got[0], test.want)
			}
		})
	}

	inventory := Inventory{Language: "python", Members: []Member{open, method("pkg", "generate")}}
	got := bySignature(inventory, []Rule{curve}, "root")
	if got["pkg#generate(**kwargs)"] != "review" || got["pkg#generate()"] != "missing" {
		t.Fatalf("merged **kwargs with an empty signature: %v", got)
	}
	alternate := details(method("pkg", "generate", "str", "bytes"), "algorithm", "?seed")
	alternate.ParameterDetails[0].KeywordOnly = true
	alternate.ParameterDetails[1].KeywordOnly = true
	inventory.Members = []Member{closed, alternate}
	got = bySignature(inventory, []Rule{curve}, "root")
	if got["pkg#generate(curve: str, seed: bytes)"] != "direct" || got["pkg#generate(algorithm: str, seed: bytes)"] != "missing" {
		t.Fatalf("merged different keyword overloads: %v", got)
	}
}

func TestPythonKeywordDependencyEvidence(t *testing.T) {
	agreement := details(method("pkg", "agree", "typing.Callable", "pkg.Key"), "kdf", "?key")
	agreement.ParameterDetails[0].KeywordOnly = true
	agreement.ParameterDetails[1].KeywordOnly = true
	root := named(declaration("root", "pkg", "agree", "*", "*"), "kdf", "?key")
	root.Parameters[1].Children = []string{"import"}
	rules := []Rule{root, declaration("import", "pkg", "import_key", "bytes")}
	inventory := Inventory{Language: "python", Members: []Member{agreement, method("pkg", "import_key", "bytes")}}
	if got := statuses(t, inventory, rules); !reflect.DeepEqual(got, []string{"direct", "contextual"}) {
		t.Fatalf("declared keywords did not reach the import: %v", got)
	}
	inventory.Members[0] = Member{Owner: "pkg", DeclaredBy: "pkg", Name: "agree", Kind: "function", VariadicKeywords: true}
	if got := statuses(t, inventory, rules); !reflect.DeepEqual(got, []string{"review", "review"}) {
		t.Fatalf("uncertain keyword evidence should propagate: %v", got)
	}
}

func TestPythonModuleFactoryArguments(t *testing.T) {
	const module = "pkg.keys"
	newScheme := details(method("pkg.scheme", "new", "pkg.Other | pkg.keys.Key", "str", "str"), "key", "mode", "?encoding")
	root := named(declaration("root", "pkg.scheme", "new", module, "str", "str"), "key", "mode", "?encoding")
	root.Parameters[0].Children = []string{"generate", "construct", "import"}
	generate := named(declaration("generate", module, "generate", "int"), "bits")
	generate.Owners = append(generate.Owners, "other.keys")
	construct := withRule(declaration("construct", module, "construct"), func(r *Rule) { r.ArgumentMode = "any" })
	importKey := declaration("import", module, "import_key", "bytes")
	factory := func(name, parameter string) Member {
		member := method(module, name, parameter)
		member.Kind, member.Static, member.ReturnType = "function", true, "pkg.keys.Key"
		return member
	}
	inventory := Inventory{
		Language: "python", Types: []Type{{Name: module, Module: true}},
		Members: []Member{newScheme, details(factory("generate", "int"), "bits"), factory("construct", "tuple"), factory("import_key", "bytes")},
	}
	rules := []Rule{root, generate, construct, importKey}
	if got := statuses(t, inventory, rules); !reflect.DeepEqual(got, []string{"contextual", "contextual", "contextual", "direct"}) {
		t.Fatalf("module-bound argument and key factories: %v", got)
	}

	// A factory can resolve only its own argument. A mismatched mode still
	// makes the whole path uncertain, as for a non-string Literal.
	inventory.Members[0].Parameters[1] = "int"
	if got := statuses(t, inventory, rules); !reflect.DeepEqual(got, []string{"review", "review", "review", "review"}) {
		t.Fatalf("factory masked an unrelated parameter mismatch: %v", got)
	}
}

func TestPythonModuleFactoryEvidence(t *testing.T) {
	const module = "pkg.keys"
	consume := method("pkg", "consume", "pkg.keys.Key | None")
	makeKey := method(module, "make", "int")
	makeKey.Kind, makeKey.Static, makeKey.ReturnType = "function", true, "pkg.keys.Key"
	child := declaration("child", module, "make", "int")
	for _, test := range []struct {
		name    string
		factory Member
		rule    Rule
		want    string
	}{
		{"positional", makeKey, child, "direct"},
		{"subtype in union", withMember(makeKey, func(m *Member) { m.ReturnType = "pkg.SubKey | None" }), child, "direct"},
		{"same module, wrong type", withMember(makeKey, func(m *Member) { m.ReturnType = "pkg.keys.Other" }), child, "review"},
		{"unknown result", withMember(makeKey, func(m *Member) { m.ReturnType = "typing.Any | None" }), child, "review"},
		{"excluded factory", withMember(makeKey, func(m *Member) { m.Exclusion = "unavailable" }), child, "review"},
		{"method", withMember(makeKey, func(m *Member) { m.Kind = "method" }), child, "review"},
		{"wrong owner", makeKey, declaration("child", "pkg.other", "make", "int"), "review"},
		{"wrong name", makeKey, declaration("child", module, "other", "int"), "review"},
		{"wrong arity", makeKey, declaration("child", module, "make"), "review"},
		{"uncertain child", makeKey, declaration("child", module, "make", "str"), "review"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := declaration("root", "pkg", "consume", module)
			root.Parameters[0].Children = []string{"child"}
			// A factory linked only to a different parameter cannot help consume.
			other := declaration("other", "pkg", "save", module)
			other.Parameters[0].Children = []string{"unlinked"}
			unlinked := declaration("unlinked", module, "make", "int")
			inventory := Inventory{
				Language: "python", Types: []Type{{Name: module, Module: true}}, Members: []Member{consume, test.factory},
				Hierarchy: map[string][]string{"pkg.SubKey": {"pkg.keys.Key"}},
			}
			got := bySignature(inventory, []Rule{root, test.rule, other, unlinked}, "root", "other")
			if got[Signature(consume)] != test.want {
				t.Fatalf("got %v, want consumer %s", got, test.want)
			}
		})
	}
}

func TestGoSemantics(t *testing.T) {
	newCipher := withMember(method("crypto/aes", "NewCipher", "[]byte"), func(m *Member) { m.Kind, m.Static, m.ReturnType = "function", true, "crypto/cipher.Block" })
	gcm := withMember(method("crypto/cipher", "NewGCM", "crypto/cipher.Block"), func(m *Member) { m.Kind, m.Static, m.ReturnType = "function", true, "crypto/cipher.AEAD" })
	generate := method("crypto/ecdh.Curve", "GenerateKey", "io.Reader")
	generate.ReturnType = "*crypto/ecdh.PrivateKey"
	config := details(constructor("crypto/tls.Config", "uint16", "uint16", "[]uint16"), "?MinVersion", "?MaxVersion", "?CipherSuites")
	inventory := Inventory{Language: "go", Members: []Member{newCipher, gcm, generate, config}}
	rules := []Rule{
		withRule(declaration("root", "crypto/aes", "NewCipher", "[]byte"), func(r *Rule) { r.Children = []string{"gcm"} }),
		declaration("gcm", "crypto/cipher", "NewGCM", "cipher.Block"),
		withRule(declaration("curve", "*ecdh.Curve", "GenerateKey", "io.Reader"), func(r *Rule) { r.Owners = []string{"*ecdh.Curve", "ecdh.Curve"} }),
		declaration("tls", "crypto/tls.Config", "<init>", "CipherSuites", "MinVersion", "MaxVersion"),
	}

	// Package paths normalize to package names, pointers are ignored, and literals bind fields.
	got := statuses(t, inventory, rules, "root", "curve", "tls")
	if want := []string{"direct", "contextual", "direct", "direct"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if normalizeGo("*crypto/dsa.Parameters") != "*dsa.Parameters" || normalizeGo("func() golang.org/x/crypto/sha3.SHA3") != "func() sha3.SHA3" {
		t.Fatal("Go normalization")
	}

	// Import paths compare in full: same-named packages of different modules do not match,
	// while rule owners written as a package name still match by name.
	extract := func(owner string) Member {
		return withMember(method(owner, "Extract", "[]byte"), func(m *Member) { m.Kind, m.Static, m.ReturnType = "function", true, "[]byte" })
	}
	paths := Inventory{Language: "go", Members: []Member{extract("crypto/hkdf"), extract("golang.org/x/crypto/hkdf")}}
	got = statuses(t, paths, []Rule{declaration("root", "golang.org/x/crypto/hkdf", "Extract", "[]byte")})
	if !reflect.DeepEqual(got, []string{"missing", "direct"}) {
		t.Fatalf("full import paths: %v", got)
	}
	got = statuses(t, paths, []Rule{declaration("root", "hkdf", "Extract", "[]byte")})
	if !reflect.DeepEqual(got, []string{"direct", "direct"}) {
		t.Fatalf("package-name owner: %v", got)
	}
}

func TestCPPGlobalFunctions(t *testing.T) {
	function := Member{Owner: "libcrypto", DeclaredBy: "libcrypto", Kind: "function", Static: true, Name: "fetch", Parameters: []string{"int"}}
	root := declaration("root", "<global>", "fetch", "*")
	for _, tc := range []struct {
		name   string
		rule   Rule
		member Member
		want   string
	}{
		{"global", root, function, "direct"},
		{"empty owner", withRule(root, func(r *Rule) { r.Owners = nil }), function, "missing"},
		{"module is not a receiver", declaration("root", "libcrypto", "fetch", "*"), function, "missing"},
		{"member call", root, method("libcrypto", "fetch", "int"), "missing"},
		{"wildcards", declaration("root", "*", "*", "*"), function, "direct"},
		{"ordered zero", declaration("root", "<global>", "fetch"), function, "missing"},
		{"any", withRule(declaration("root", "<global>", "fetch"), func(r *Rule) { r.ArgumentMode = "any" }), function, "direct"},
		{"even identical types need review", declaration("root", "<global>", "fetch", "int"), function, "review"},
		{"named", withRule(root, func(r *Rule) { r.NamedParameters = true }), function, "review"},
		{"too many", declaration("root", "<global>", "fetch", "*", "*"), function, "missing"},
		{"variadic", declaration("root", "<global>", "fetch", "*", "*"), withMember(function, func(m *Member) { m.Variadic = true }), "direct"},
		{"typed tail", declaration("root", "<global>", "fetch", "*", "int"), withMember(function, func(m *Member) { m.Variadic = true }), "review"},
		{"missing fixed argument", declaration("root", "<global>", "fetch"), withMember(function, func(m *Member) { m.Variadic = true }), "missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inventory := Inventory{Language: "cpp", Members: []Member{tc.member}}
			if got := statuses(t, inventory, []Rule{tc.rule}); got[0] != tc.want {
				t.Fatalf("got %s, want %s", got[0], tc.want)
			}
		})
	}

	root.Children = []string{"use"}
	root.Parameters[0].Children = []string{"make"}
	rules := []Rule{root, declaration("use", "<global>", "use"), declaration("make", "<global>", "make")}
	inventory := Inventory{Language: "cpp", Members: []Member{function,
		{Owner: "other", Name: "use", Kind: "function"}, {Owner: "other", Name: "make", Kind: "function"}}}
	if got := statuses(t, inventory, rules); !reflect.DeepEqual(got, []string{"direct", "contextual", "contextual"}) {
		t.Fatalf("unrestricted follow-ups: %v", got)
	}
	root.Parameters[0].Type = "int"
	if got := statuses(t, inventory, rules); !reflect.DeepEqual(got, []string{"review", "review", "review"}) {
		t.Fatalf("review evidence lost on follow-ups: %v", got)
	}
}

func TestCSharpSemantics(t *testing.T) {
	create := withMember(method("System.Security.Cryptography.Aes", "Create"), func(m *Member) { m.Static, m.ReturnType = true, "System.Security.Cryptography.Aes" })
	inherited := withMember(method("System.Security.Cryptography.AesCng", "set_Mode", "System.Security.Cryptography.CipherMode"), func(m *Member) {
		m.DeclaredBy, m.ReturnType = "System.Security.Cryptography.SymmetricAlgorithm", "System.Void"
	})
	setMode := withMember(method("System.Security.Cryptography.Aes", "set_Mode", "System.Security.Cryptography.CipherMode"), func(m *Member) {
		m.DeclaredBy, m.ReturnType = "System.Security.Cryptography.SymmetricAlgorithm", "System.Void"
	})
	gcm := details(constructor("System.Security.Cryptography.AesGcm", "System.Byte[]", "System.Int32"), "key", "tagSizeInBytes")
	connect := details(method("MailKit.MailService", "Connect", "System.String", "System.Int32", "System.Boolean", "System.Threading.CancellationToken"), "host", "port", "useSsl", "?cancellationToken")
	connectOptions := details(method("MailKit.MailService", "Connect", "System.String", "System.Int32", "MailKit.Security.SecureSocketOptions", "System.Threading.CancellationToken"), "host", "port", "options", "?cancellationToken")
	inventory := Inventory{Language: "csharp", Members: []Member{create, inherited, setMode, gcm, connect, connectOptions}, Hierarchy: map[string][]string{
		"System.Security.Cryptography.Aes": {"System.Security.Cryptography.SymmetricAlgorithm"}, "System.Security.Cryptography.AesCng": {"System.Security.Cryptography.Aes"},
	}}
	mode := declaration("mode", "*", "set_Mode", "*")
	rules := []Rule{
		withRule(declaration("root", "Aes", "Create"), func(r *Rule) { r.Children = []string{"mode"} }),
		mode,
		named(declaration("gcm", "AesGcm", "<init>", "*", "int"), "key", "?tagSizeInBytes"),
		named(declaration("mail", "*", "Connect", "*", "int", "SecureSocketOptions", "bool", "*"), "host", "port", "options", "?useSsl", "?cancellationToken"),
	}

	// Receiver follow-ups apply to the factory's result type and its subtypes' inherited setters.
	got := bySignature(inventory, rules, "root", "gcm", "mail")
	want := map[string]string{
		"System.Security.Cryptography.Aes#Create()":                                                                                          "direct",
		"System.Security.Cryptography.Aes#set_Mode(System.Security.Cryptography.CipherMode)":                                                 "contextual",
		"System.Security.Cryptography.AesCng#set_Mode(System.Security.Cryptography.CipherMode)":                                              "contextual",
		"System.Security.Cryptography.AesGcm#<init>(System.Byte[], System.Int32)":                                                            "direct",
		"MailKit.MailService#Connect(System.String, System.Int32, System.Boolean, System.Threading.CancellationToken)":                       "missing",
		"MailKit.MailService#Connect(System.String, System.Int32, MailKit.Security.SecureSocketOptions, System.Threading.CancellationToken)": "direct",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if normalizeCSharp("System.ReadOnlySpan`1") != "ReadOnlySpan" || normalizeCSharp("System.Int32&") != "int" || normalizeCSharp("System.Environment+SpecialFolder") != "SpecialFolder" {
		t.Fatal("C# normalization")
	}
}

func bySignature(inventory Inventory, rules []Rule, roots ...string) map[string]string {
	result := map[string]string{}
	for _, member := range Compare(inventory, Selection{Roots: roots, Rules: rules}) {
		result[member.Signature] = member.Status
	}
	return result
}

func TestWildcardOwnersAndVariadicBinding(t *testing.T) {
	// A "*" owner matches any receiver in every language, including Go's pointer handling.
	for _, language := range []string{"java", "python", "go", "csharp"} {
		inventory := Inventory{Language: language, Members: []Member{method("lib.Type", "Init", "int")}}
		if got := statuses(t, inventory, []Rule{declaration("root", "*", "Init", "int")}); got[0] != "direct" {
			t.Fatalf("%s wildcard owner: %v", language, got)
		}
	}

	// Named rules bind surplus arguments to a params array, as positional rules do.
	format := withMember(details(method("System.String", "Format", "System.String", "System.Object[]"), "format", "?args"), func(m *Member) { m.Static, m.ReturnType, m.Variadic = true, "System.String", true })
	inventory := Inventory{Language: "csharp", Members: []Member{format}}
	rule := named(declaration("root", "*", "Format", "string", "*", "*", "*"), "format", "", "", "")
	if got := statuses(t, inventory, []Rule{rule}); got[0] != "direct" {
		t.Fatalf("params binding: %v", got)
	}
}

func TestExplicitSelectionAndModules(t *testing.T) {
	inventory := Inventory{NamespaceSeparator: ".", Hierarchy: map[string][]string{}, Types: []Type{
		{Name: "lib.hashes", Namespace: "lib.hashes", Module: true},
		{Name: "lib.util", Namespace: "lib.util", Module: true},
		{Name: "lib.empty", Namespace: "lib.empty", Module: true},
		{Name: "lib.hashes.Engine", Namespace: "lib.hashes"},
		{Name: "lib.hashes.Base", Namespace: "lib.hashes", Abstract: true},
		{Name: "lib.hashes.Other", Namespace: "lib.hashes"},
	}}
	function := func(owner, name string) MatchedMember {
		return scored(withMember(method(owner, name), func(m *Member) { m.Kind, m.Static, m.ReturnType = "function", true, "bytes" }), "direct")
	}
	members := []MatchedMember{
		function("lib.hashes", "sha256"), function("lib.hashes", "helper"), function("lib.util", "encode"),
		scored(constructor("lib.hashes.Engine"), "direct"), scored(withMember(method("lib.hashes.Engine", "digest"), func(m *Member) { m.ReturnType = "bytes" }), "missing"),
		scored(withMember(method("lib.hashes.Base", "create"), func(m *Member) { m.Static, m.ReturnType = true, "lib.hashes.Base" }), "missing"),
		scored(constructor("lib.hashes.Other"), "direct"),
	}
	profile := fixtureProfile()
	profile.Packages = []Namespace{{Name: "lib", Recursive: true}}
	profile.ExplicitTypes = map[string]ExplicitType{
		"lib.hashes":        {Family: "Digest", Reason: "Module functions", Methods: []Method{{Name: "sha256"}}, MethodsOnly: true},
		"lib.hashes.Engine": {Family: "Digest", Reason: "Engine", Methods: []Method{{Name: "digest"}}, MethodsOnly: true},
		"lib.hashes.Base":   {Family: "Digest", Reason: "Abstract factory", Methods: []Method{{Name: "create"}}},
		"lib.absent":        {Family: "Digest", Reason: "Added later"},
	}

	// Contract selection leaves modules with functions for review and ignores empty ones.
	result := MeasureAlgorithms(inventory, members, profile)
	decisions := map[string]string{}
	for _, decision := range result.Selection {
		decisions[decision.Name] = decision.Status
	}
	if decisions["lib.util"] != "unclassified" || decisions["lib.empty"] != "excluded" || decisions["lib.hashes"] != "included" {
		t.Fatalf("module decisions: %v", decisions)
	}

	// Explicit selection scores only listed types; methodsOnly drops constructors.
	profile.TypeSelection = "explicit"
	result = MeasureAlgorithms(inventory, members, profile)
	statuses := map[string]string{}
	for _, algorithm := range result.Types {
		statuses[algorithm.Name] = algorithm.Status + "/" + string(rune('0'+algorithm.TotalEntryPoints))
	}
	want := map[string]string{"lib.hashes": "complete/1", "lib.hashes.Engine": "missing/1", "lib.hashes.Base": "missing/1"}
	if !reflect.DeepEqual(statuses, want) || result.Provisional {
		t.Fatalf("explicit selection: %v provisional=%v", statuses, result.Provisional)
	}
	if !reflect.DeepEqual(result.Drift.AbsentExplicitTypes, []string{"lib.absent"}) {
		t.Fatalf("absent explicit types: %v", result.Drift.AbsentExplicitTypes)
	}
}
