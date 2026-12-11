# Ecosystem adapter contract, v1

An adapter resolves a specific library artifact and returns its public API
inventory. The Go core selects detector rules, matches signatures, applies the
scope profile, and computes percentages and gaps. A new ecosystem gets its own
adapter and translates native names into the same vocabulary used by its rule
manifest and scope profile.

## Request and result

The [Go interface](../internal/adapter/adapter.go) takes a context and a request.

```go
type Adapter interface {
    Inventory(context.Context, Request) (coverage.Inventory, error)
}
```

The request includes the library descriptor from the manifest, language,
requested version, inventory namespaces, optional local artifact, artifact cache,
optional saved inventory, and diagnostic writer. Cancellation must stop downloads
and helper processes. Diagnostics go to the writer; stdout belongs to CLI results.

The result must validate against
[api-inventory.schema.json](../schemas/api-inventory.schema.json), with schema ID
`urn:cbomkit:coverage:api-inventory:1`. The same document is written by
`--save-inventory` and read by `--inventory`.

| Field | Meaning |
| --- | --- |
| `schemaVersion` | Contract version, currently `1` |
| `language` | Matches the rule manifest and profile |
| `library.id`, `library.version` | Library identity and inspected release |
| `adapter.name`, `adapter.version` | Inventory producer and its normalization version |
| `runtime.name`, `runtime.version` | Runtime used for inspection, since runtime changes can affect API visibility |
| `artifactVersion`, `artifactSha256` | Release reported by the artifact and SHA-256 of its exact bytes |
| `namespaceSeparator` | Namespace boundary, e.g. `.` for Java or `/` for Go import paths |
| `namespaces` | Scope actually inspected, with an explicit recursion flag |
| `universalTypes` | Broad root types that must not turn arbitrary methods into factory candidates |
| `symbols` | All artifact type/module symbols, including symbols outside inspected namespaces |
| `hierarchy` | Direct ancestry by canonical type ID, including external parameter and return types |
| `types` | Public type/module owners with explicit namespace and abstract/interface/enum flags |
| `members` | Public callable signatures under their usable receiver/owner |

The fixture [api-inventory.json](../testdata/api-inventory.json) is a complete
example. Schema versions and adapter versions are separate. A changed document
shape requires a new schema version; changed ecosystem normalization can require
a new adapter version. Unknown schema versions fail validation. Java currently
accepts producer `java` at version `1`.

## Normalization rules

- Names are canonical symbol IDs matching the detector's exported signatures.
  The core uses the explicit namespace on each type rather than splitting its ID.
- Include publicly usable types only. An inaccessible enclosing type makes a
  nested Java type inaccessible. Record abstract/interface/enum flags so scope
  selection can explain exclusions. Unsupported flags are false for other owners.
- Include inherited callable APIs under the public owner where a caller can use
  them. `declaredBy` records the declaration origin. Exclude synthetic/bridge
  duplicates and universal root-object methods in the adapter.
- `kind` is `constructor`, `method`, or `function`. Java constructors use the
  rule exporter's `<init>` name. A free function can use a module descriptor as
  its owner; its normalized name must agree with the matching ecosystem exporter.
- `parameters` contains canonical declared types in order. Java erases generic
  parameters and expresses arrays with `[]`. `static` and `returnType` support
  factory selection and are required for methods and functions. Explicit static
  entry points are configured in profiles.
- Every public owner appears in `symbols`, `types`, and `hierarchy`. Every
  referenced hierarchy parent has a hierarchy entry; leaf types have `[]`.
  Ancestry must be acyclic. Additional external types can appear in `hierarchy`
  without being public artifact owners in `types`. Callable declaring, parameter,
  and return types must also have hierarchy records, including primitive/void leaves.
- If a callable is intentionally unusable, retain it with an `exclusion` reason.
  Broader semantic exclusions and algorithm classifications belong in profiles.
- Namespace inventories must be complete for their declared scope. The adapter
  may inspect a broader scope than requested and must record that actual scope.
  Recursive namespace matching respects `namespaceSeparator` boundaries.

The shared matcher currently estimates ordered declaration compatibility using
exact types, ancestry, wildcard rules, and covariant array ancestry. Named binding
is marked for review. Richer semantics for another ecosystem may require extending
the shared model and contract. Returning a normalized inventory alone does not
prove that all language-specific call semantics are supported.

## Failures and cache reuse

Return a complete inventory or an error. Failed downloads, missing dependencies,
reflection failures, unsupported formats, incompatible saved inventory versions,
and an unverified release must fail measurement. Partial inventories must not
silently reduce the denominator.

Before reusing saved metadata, bind it to the requested language, adapter,
library ID, version, artifact checksum, and namespace coverage. Exact scope can
reuse a recursive inventory of its parent namespace. Recursive scope cannot
reuse an exact-only inventory. The CLI also checks that all profile packages
were inventoried, including when `inventoryPackages` overrides acquisition scope.

Version interpretation belongs to the ecosystem adapter. The Java adapter
accepts numeric versions and treats trailing zero components as equivalent.
It checks the JAR's `Implementation-Version`, falling back to `Bundle-Version`.
The requested release must agree with both inventory version fields.

## Current Java implementation

The Java adapter acquires Maven Central JARs or uses `--jar`. Its embedded
`LibraryApiInventory.java` helper uses only the standard JDK and never needs
detector classes. It reads multi-release JARs for the inspection runtime, uses a
platform-parent class loader, and disables library class initialization. Missing
dependencies fail inspection. The runtime version is recorded in the inventory.

Reflection JSON from the helper is private to this adapter. The adapter translates
it into the public v1 contract and validates the result. An explicit importer
handles the previous PoC's cache format after checksum verification; fresh saves
always use v1. Future Go, Python, and C# inspection code can use different runtimes
while producing the same public inventory contract.

Adapters are selected in the [application workflow](../internal/app/measure.go).
Cobra commands handle arguments and terminal output independently of that workflow.
An external-process adapter protocol or dynamic plugin loader can be added later
around the versioned JSON boundary. No detector or profile data needs to be exposed
to ecosystem inspection.
