package coverage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/cbomkit/cribrate/schemas"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

var compiledSchemas sync.Map

// Contracts lists the JSON documents with bundled schemas.
var Contracts = []string{"rule-manifest", "scope-profile", "api-inventory", "coverage-baseline"}

func Validate(data []byte, kind string) error {
	// Compile only trusted embedded schemas; document $schema values never cause fetches.
	if !slices.Contains(Contracts, kind) {
		return fmt.Errorf("unknown contract %q", kind)
	}
	cached, ok := compiledSchemas.Load(kind)
	if !ok {
		source, err := schemas.Files.ReadFile(kind + ".schema.json")
		if err != nil {
			return err
		}
		definition, err := jsonschema.UnmarshalJSON(bytes.NewReader(source))
		if err != nil {
			return err
		}
		compiler := jsonschema.NewCompiler()
		compiler.DefaultDraft(jsonschema.Draft2020)
		location := "urn:cbomkit:cribrate:" + kind
		if err := compiler.AddResource(location, definition); err != nil {
			return err
		}
		schema, err := compiler.Compile(location)
		if err != nil {
			return err
		}
		cached, _ = compiledSchemas.LoadOrStore(kind, schema)
	}
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("%s: %w", kind, err)
	}
	if kind == "rule-manifest" {
		if err := requireRuleSetTags(data); err != nil {
			return err
		}
	}
	if err := cached.(*jsonschema.Schema).Validate(document); err != nil {
		return fmt.Errorf("%s: %w", kind, err)
	}

	// Reference and identity constraints span records and need semantic validation.
	switch kind {
	case "rule-manifest":
		var manifest Manifest
		if err := json.Unmarshal(data, &manifest); err != nil {
			return err
		}
		return validateManifest(manifest)
	case "api-inventory":
		var inventory Inventory
		if err := json.Unmarshal(data, &inventory); err != nil {
			return err
		}
		return validateInventory(inventory)
	case "scope-profile":
		var profile Profile
		if err := json.Unmarshal(data, &profile); err != nil {
			return err
		}
		if err := ValidateProfile(profile); err != nil {
			return fmt.Errorf("%s: %w", kind, err)
		}
	case "coverage-baseline":
		var baseline Baseline
		if err := json.Unmarshal(data, &baseline); err != nil {
			return err
		}
		if err := validateBaseline(baseline); err != nil {
			return fmt.Errorf("%s: %w", kind, err)
		}
	}
	return nil
}

func Load(path, kind string, target any) ([]byte, error) {
	// Validate the original bytes before decoding into a potentially narrower Go type.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := Validate(data, kind); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, target); err != nil {
		return nil, err
	}
	return data, nil
}

// requireRuleSetTags rejects exports that predate rule-set tags, that write platform
// sets without versions, or that still carry the library catalogue, with one actionable
// error instead of one schema violation per rule or set.
func requireRuleSetTags(data []byte) error {
	var header struct {
		Libraries    json.RawMessage `json:"libraries"`
		LibraryRoots json.RawMessage `json:"libraryRoots"`
		Rules        []struct {
			DeclaringRuleSet *string `json:"declaringRuleSet"`
		} `json:"rules"`
		RuleSets []struct {
			Versions map[string]any `json:"versions"`
		} `json:"ruleSets"`
	}
	if json.Unmarshal(data, &header) != nil || len(header.Rules) == 0 {
		return nil
	}
	if header.Libraries != nil || header.LibraryRoots != nil {
		return fmt.Errorf("rule-manifest: the manifest carries a library catalogue (libraries, libraryRoots), which profiles now declare; re-export with a current sonar-cryptography (coverage/export-rule-manifest.py)")
	}
	declared := false
	for _, rule := range header.Rules {
		declared = declared || rule.DeclaringRuleSet != nil
	}
	if !declared {
		return fmt.Errorf("rule-manifest: no rule records its declaringRuleSet; re-export with a sonar-cryptography that exports rule-set tags (coverage/export-rule-manifest.py)")
	}
	for _, set := range header.RuleSets {
		if _, platform := set.Versions["platform"]; set.Versions == nil || !platform {
			return fmt.Errorf("rule-manifest: a rule set has no versions or no platform flag; re-export with a sonar-cryptography that tags platform rule sets (coverage/export-rule-manifest.py)")
		}
	}
	return nil
}

func validateManifest(manifest Manifest) error {
	// Check identities before resolving any root, receiver, or parameter edge.
	rules := map[string]bool{}
	sets := map[string]bool{}
	for _, rule := range manifest.Rules {
		if rules[rule.ID] {
			return fmt.Errorf("duplicate rule IDs: %s", rule.ID)
		}
		rules[rule.ID] = true
	}
	for _, set := range manifest.RuleSets {
		if sets[set.ID] {
			return fmt.Errorf("duplicate rule-set IDs: %s", set.ID)
		}
		sets[set.ID] = true
	}

	// Resolve graph edges and rule-set provenance after every identity is known.
	references := append([]string{}, manifest.Roots...)
	for _, rule := range manifest.Rules {
		references = append(references, rule.Children...)
		for _, parameter := range rule.Parameters {
			references = append(references, parameter.Children...)
		}
		if rule.DeclaringRuleSet == nil {
			return fmt.Errorf("rule %s has no declaringRuleSet; re-export the manifest with a sonar-cryptography that exports rule-set tags", rule.ID)
		}
		if !sets[*rule.DeclaringRuleSet] {
			return fmt.Errorf("unknown declaring rule set %s", *rule.DeclaringRuleSet)
		}
	}
	for _, id := range references {
		if !rules[id] {
			return fmt.Errorf("unknown rule references: %s", id)
		}
	}

	// Tags must be ordered ranges the engine would accept, and an id is either a library
	// or a platform, as the engine requires.
	platforms := map[string]bool{}
	for _, set := range manifest.RuleSets {
		if set.Versions == nil || set.Versions.Library == nil || *set.Versions.Library == "" {
			return fmt.Errorf("rule set %s has no library", set.ID)
		}
		library := *set.Versions.Library
		if platform, seen := platforms[library]; seen && platform != set.Versions.Platform {
			return fmt.Errorf("rule set %s declares %q as a %s, another set as a %s", set.ID, library, kindOf(set.Versions.Platform), kindOf(platform))
		}
		platforms[library] = set.Versions.Platform
		bounds := Bounds{}
		if set.Versions.Since != nil {
			bounds.Since = *set.Versions.Since
		}
		if set.Versions.Until != nil {
			bounds.Until = *set.Versions.Until
		}
		if err := orderFor(manifest.Language, library).validate(bounds, "rule set "+set.ID); err != nil {
			return err
		}
	}
	return nil
}

func validateInventory(inventory Inventory) error {
	// Public types must belong to the inspected namespace and have resolvable hierarchy records.
	types := map[string]bool{}
	for _, descriptor := range inventory.Types {
		if types[descriptor.Name] {
			return fmt.Errorf("duplicate inventory type %s", descriptor.Name)
		}
		types[descriptor.Name] = true
		if !slices.Contains(inventory.Symbols, descriptor.Name) {
			return fmt.Errorf("inventory type missing from symbols: %s", descriptor.Name)
		}
		if _, ok := inventory.Hierarchy[descriptor.Name]; !ok {
			return fmt.Errorf("inventory type missing from hierarchy: %s", descriptor.Name)
		}
		// Header-scoped modules use the library name for grouping. Their
		// individual declarations, rather than the module, must be in scope.
		inside := inventory.SchemaVersion == 4 && inventory.Language == "cpp" && descriptor.Module && descriptor.Namespace == descriptor.Name
		for _, scope := range inventory.Namespaces {
			inside = inside || MatchesNamespace(descriptor.Namespace, scope, inventory.NamespaceSeparator)
		}
		if !inside {
			return fmt.Errorf("inventory type outside inspected namespaces: %s", descriptor.Name)
		}
	}

	// Every callable needs a public owner and complete declared type ancestry.
	for _, member := range append(slices.Clip(inventory.Members), inventory.DirectMembers...) {
		if !types[member.Owner] {
			return fmt.Errorf("inventory member has unknown public owner %s", member.Owner)
		}
		for _, header := range member.Headers {
			if !inventory.CoversPackage(Namespace{Name: header}) {
				return fmt.Errorf("inventory member %s outside inspected headers: %s", member.Name, header)
			}
		}
		if member.ParameterDetails != nil && len(member.ParameterDetails) != len(member.Parameters) {
			return fmt.Errorf("inventory member %s has misaligned parameter details", Signature(member))
		}
		references := append([]string{member.DeclaredBy}, member.Parameters...)
		if member.ReturnType != "" {
			references = append(references, member.ReturnType)
		}
		for _, name := range references {
			for _, alternative := range Alternatives(name) {
				if _, ok := inventory.Hierarchy[alternative]; !ok {
					return fmt.Errorf("inventory callable type missing from hierarchy: %s", alternative)
				}
			}
		}
	}
	for alias := range inventory.UnresolvedAliases {
		index := strings.LastIndex(alias, inventory.NamespaceSeparator)
		if index <= 0 || index+len(inventory.NamespaceSeparator) == len(alias) || !types[alias[:index]] {
			return fmt.Errorf("unresolved alias %s must qualify a name on a public owner", alias)
		}
	}
	for alias, target := range inventory.Aliases {
		if _, ok := inventory.Hierarchy[target]; !ok && !types[target] {
			return fmt.Errorf("inventory alias %s targets unknown symbol %s", alias, target)
		}
	}

	// Reject inheritance cycles and missing parent records instead of guessing ancestry.
	state := map[string]int{}
	var visit func(string) error
	visit = func(name string) error {
		if state[name] == 1 {
			return fmt.Errorf("inventory hierarchy cycle at %s", name)
		}
		if state[name] == 2 {
			return nil
		}
		parents, ok := inventory.Hierarchy[name]
		if !ok {
			return fmt.Errorf("inventory hierarchy missing parent %s", name)
		}
		state[name] = 1
		for _, parent := range parents {
			if err := visit(parent); err != nil {
				return err
			}
		}
		state[name] = 2
		return nil
	}
	for name := range inventory.Hierarchy {
		if err := visit(name); err != nil {
			return err
		}
	}
	return nil
}

var numericVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*$`)

func NormalizeVersion(value string) (string, error) {
	if !numericVersion.MatchString(value) {
		return "", fmt.Errorf("expected a numeric library version, got %q", value)
	}

	// Compare arbitrary-size numeric components without integer overflow.
	parts := strings.Split(value, ".")
	for index, part := range parts {
		parts[index] = strings.TrimLeft(part, "0")
		if parts[index] == "" {
			parts[index] = "0"
		}
	}
	for len(parts) > 1 && parts[len(parts)-1] == "0" {
		parts = parts[:len(parts)-1]
	}
	return strings.Join(parts, "."), nil
}

func WriteJSON(path string, document any) error {
	// Finish serialization before opening a publication file.
	data, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomic(path, func(writer io.Writer) error {
		_, err := writer.Write(append(data, '\n'))
		return err
	})
}

func kindOf(platform bool) string {
	if platform {
		return "platform"
	}
	return "library"
}
