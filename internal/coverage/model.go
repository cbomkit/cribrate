// Package coverage owns the contracts, rule selection, and declaration coverage calculation.
package coverage

import "encoding/json"

type Artifact struct {
	Ecosystem   string `json:"ecosystem"`
	Coordinates string `json:"coordinates"`
	// Repository, Dependencies, and Framework are optional acquisition hints that
	// scope profiles can declare; detector manifests carry only ecosystem and coordinates.
	Repository   string   `json:"repository,omitempty"`
	Dependencies []string `json:"dependencies,omitempty"`
	Framework    string   `json:"framework,omitempty"`
}

type Library struct {
	ID       string    `json:"id"`
	Adapter  string    `json:"adapter"`
	Artifact *Artifact `json:"artifact"`
}

type Parameter struct {
	Type     string   `json:"type"`
	Exact    bool     `json:"exact"`
	Children []string `json:"children"`
	Name     *string  `json:"name,omitempty"`
	Optional bool     `json:"optional,omitempty"`
	Factory  string   `json:"factory,omitempty"`
}

type Rule struct {
	ID                string      `json:"id"`
	Owners            []string    `json:"owners"`
	Names             []string    `json:"names"`
	ExactOwner        bool        `json:"exactOwner"`
	ArgumentMode      string      `json:"argumentMode"`
	Parameters        []Parameter `json:"parameters"`
	NamedParameters   bool        `json:"namedParameters"`
	Children          []string    `json:"children"`
	Context           string      `json:"context,omitempty"`
	ContextProperties *string     `json:"contextProperties,omitempty"`
	DeclaringRuleSet  *string     `json:"declaringRuleSet,omitempty"`
}

// LibraryTag is a rule set's @LibraryVersions annotation: the library or platform id,
// whether it is a platform, and the half-open release range [Since, Until) in which
// the engine runs the set's rules.
type LibraryTag struct {
	Library *string `json:"library"`
	// Platform marks an API the runtime provides, such as jdk, go or dotnet, whose
	// sets run under any selection that does not name the platform.
	Platform bool    `json:"platform"`
	Since    *string `json:"since"`
	Until    *string `json:"until"`
	Note     string  `json:"note"`
}

type RuleSet struct {
	ID       string      `json:"id"`
	Versions *LibraryTag `json:"versions"`
}

// Manifest is a detector module's rule graph, whose rules are selected by their
// rule-set tags.
type Manifest struct {
	SchemaVersion int            `json:"schemaVersion"`
	Language      string         `json:"language"`
	Detector      map[string]any `json:"detector"`
	Roots         []string       `json:"roots"`
	Rules         []Rule         `json:"rules"`
	RuleSets      []RuleSet      `json:"ruleSets"`
}

type Namespace struct {
	Name      string `json:"name"`
	Recursive bool   `json:"recursive"`
	Reason    string `json:"reason,omitempty"`
	Bounds
}

type ExplicitType struct {
	Family        string   `json:"family"`
	Reason        string   `json:"reason"`
	Methods       []Method `json:"methods,omitempty"`
	CreationTypes []string `json:"creationTypes,omitempty"`
	// MethodsOnly counts only the listed methods, ignoring constructors and factories.
	MethodsOnly bool   `json:"methodsOnly,omitempty"`
	Source      string `json:"source,omitempty"`
	Bounds
}

// Exclusion is a reviewed reason for leaving a type out of the denominator. Profiles
// write unbounded exclusions as a plain reason string.
type Exclusion struct {
	Reason string `json:"reason"`
	Bounds
}

func (e Exclusion) MarshalJSON() ([]byte, error) {
	if !e.bounded() {
		return json.Marshal(e.Reason)
	}
	type plain Exclusion
	return json.Marshal(plain(e))
}

func (e *Exclusion) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		*e = Exclusion{}
		return json.Unmarshal(data, &e.Reason)
	}
	type plain Exclusion
	return json.Unmarshal(data, (*plain)(e))
}

// Method is a listed entry point of an explicit type, written as a plain name when
// unbounded. Bounds exclude it at releases that do not declare it yet or any more.
type Method struct {
	Name string `json:"name"`
	Bounds
}

func (m Method) MarshalJSON() ([]byte, error) {
	if !m.bounded() {
		return json.Marshal(m.Name)
	}
	type plain Method
	return json.Marshal(plain(m))
}

func (m *Method) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		*m = Method{}
		return json.Unmarshal(data, &m.Name)
	}
	type plain Method
	return json.Unmarshal(data, (*plain)(m))
}

// MethodNames lists the explicit type's method names, including bounded ones.
func (e ExplicitType) MethodNames() []string {
	names := make([]string, len(e.Methods))
	for index, method := range e.Methods {
		names[index] = method.Name
	}
	return names
}

// FactoryMethod is a static factory name, written as a plain string when unbounded.
type FactoryMethod struct {
	Name string `json:"name"`
	Bounds
}

func (f FactoryMethod) MarshalJSON() ([]byte, error) {
	if !f.bounded() {
		return json.Marshal(f.Name)
	}
	type plain FactoryMethod
	return json.Marshal(plain(f))
}

func (f *FactoryMethod) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		*f = FactoryMethod{}
		return json.Unmarshal(data, &f.Name)
	}
	type plain FactoryMethod
	return json.Unmarshal(data, (*plain)(f))
}

type Profile struct {
	Schema        string `json:"$schema,omitempty"`
	SchemaVersion int    `json:"schemaVersion"`
	Name          string `json:"name"`
	Library       string `json:"library"`
	Language      string `json:"language"`
	// Adapter and Artifact override the manifest's library descriptor so one detector
	// library group can be measured against each artifact it spans.
	Adapter  string    `json:"adapter,omitempty"`
	Artifact *Artifact `json:"artifact,omitempty"`
	// TypeSelection is "contracts" (default) or "explicit"; explicit counts only explicitTypes.
	TypeSelection string `json:"typeSelection,omitempty"`
	// ReviewedVersions lists the releases whose public API this profile was checked against.
	// Measuring another release is reported as unreviewed, with the nearest reviewed release.
	ReviewedVersions    []string                `json:"reviewedVersions,omitempty"`
	Packages            []Namespace             `json:"packages"`
	InventoryPackages   []Namespace             `json:"inventoryPackages,omitempty"`
	Families            map[string][]string     `json:"families"`
	ExplicitTypes       map[string]ExplicitType `json:"explicitTypes"`
	FactoryMethods      []FactoryMethod         `json:"factoryMethods"`
	SupportingContracts []string                `json:"supportingContracts"`
	ExcludedTypes       map[string]Exclusion    `json:"excludedTypes"`
	ExcludedPackages    []Namespace             `json:"excludedPackages,omitempty"`
	Notes               []string                `json:"notes"`
}

// Inventory is the versioned boundary between ecosystem inspection and coverage.
// Names are opaque symbol IDs; adapters supply namespace membership explicitly.
type Inventory struct {
	SchemaVersion      int                 `json:"schemaVersion"`
	Language           string              `json:"language"`
	Library            InventoryLibrary    `json:"library"`
	Adapter            Producer            `json:"adapter"`
	Runtime            Producer            `json:"runtime"`
	ArtifactVersion    string              `json:"artifactVersion"`
	ArtifactSHA256     string              `json:"artifactSha256"`
	NamespaceSeparator string              `json:"namespaceSeparator"`
	UniversalTypes     []string            `json:"universalTypes"`
	Namespaces         []Namespace         `json:"namespaces"`
	Symbols            []string            `json:"symbols"`
	Hierarchy          map[string][]string `json:"hierarchy"`
	Types              []Type              `json:"types"`
	Members            []Member            `json:"members"`
	// Aliases maps further public names of a symbol, such as Python re-exports, to its canonical name.
	Aliases map[string]string `json:"aliases,omitempty"`
	// DirectMembers require explicit selection; they are not part of the default export surface.
	DirectMembers []Member `json:"directMembers,omitempty"`
	// UnresolvedAliases records external targets, not callable signatures or type aliases.
	UnresolvedAliases map[string]string `json:"unresolvedAliases,omitempty"`
}

type Producer struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type InventoryLibrary struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

type Type struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	Abstract  bool   `json:"abstract"`
	Interface bool   `json:"interface"`
	Enum      bool   `json:"enum"`
	// Module marks a module, package or library that owns free functions.
	Module bool `json:"module,omitempty"`
}

// ParameterDetail describes binding properties that ordered type lists cannot express.
type ParameterDetail struct {
	Name        string `json:"name,omitempty"`
	Optional    bool   `json:"optional,omitempty"`
	KeywordOnly bool   `json:"keywordOnly,omitempty"`
}

type Member struct {
	Owner      string   `json:"owner"`
	DeclaredBy string   `json:"declaredBy"`
	Name       string   `json:"name"`
	Parameters []string `json:"parameters"`
	Kind       string   `json:"kind"`
	Static     bool     `json:"static"`
	ReturnType string   `json:"returnType,omitempty"`
	Exclusion  string   `json:"exclusion,omitempty"`
	// ParameterDetails is absent for ecosystems whose parameters are all required and positional.
	ParameterDetails []ParameterDetail `json:"parameterDetails,omitempty"`
	// Variadic accepts additional positional arguments beyond the declared parameters.
	Variadic bool `json:"variadic,omitempty"`
	// VariadicKeywords accepts additional keywords whose names are unknown.
	VariadicKeywords bool `json:"variadicKeywords,omitempty"`
	// C library functions can be declared by several public headers (v4).
	Headers    []string `json:"headers,omitempty"`
	Macro      bool     `json:"macro,omitempty"`
	Conditions []string `json:"conditions,omitempty"`
	Platforms  []string `json:"platforms,omitempty"`
}

type Edge struct {
	Rule  string `json:"rule"`
	Via   string `json:"via"`
	Index *int   `json:"index,omitempty"`
}

type Match struct {
	Rule   string `json:"rule"`
	Status string `json:"status"`
	Path   []Edge `json:"path"`
}

type MatchedMember struct {
	Member
	Signature    string  `json:"signature"`
	Matches      []Match `json:"matches"`
	Status       string  `json:"status"`
	Verification string  `json:"verification"`
}

type Selection struct {
	Roots        []string `json:"-"`
	Rules        []Rule   `json:"-"`
	Policy       string   `json:"policy"`
	Library      string   `json:"library"`
	Version      string   `json:"version"`
	VersionAware bool     `json:"versionAware"`
	// SelectedRules and DroppedRules count the rules the engine would and would not run.
	SelectedRules int `json:"selectedRules"`
	DroppedRules  int `json:"droppedRules"`
	// Dropped counts deselected rules by declaring rule set.
	Dropped map[string]int `json:"dropped"`
}
