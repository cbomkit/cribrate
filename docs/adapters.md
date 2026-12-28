# Ecosystem adapter contract

An adapter resolves a specific library artifact and returns its public API
inventory. The Go core selects detector rules, matches signatures, applies the
scope profile, and computes percentages and gaps. Each ecosystem has its own
adapter that translates native names into the vocabulary used by the language's
[rule manifest](rule-manifest.md).

| Adapter | Languages | Artifact sources | Inspection |
| --- | --- | --- | --- |
| `java` | Java | Maven repositories, local JARs, a JDK per release (`jdk`) | Embedded `LibraryApiInventory.java`, JDK 17+ |
| `python` | Python | PyPI wheels and sdists, local archives or source trees | Embedded `inventory.py`, Python 3.9+, never imports the package |
| `python` | Python | Installed CPython (`cpython`, `hashlib`) | Public call signatures from the selected interpreter |
| `go` | Go | go.dev source releases (`std`), proxy.golang.org module zips, local trees | `go/parser` in the CLI, no toolchain needed |
| `csharp` | C# | NuGet packages, including `Microsoft.NETCore.App.Ref` | ECMA-335 metadata reader in the CLI, no .NET SDK needed |
| `cpp` | C/C++ global calls | OpenSSL 1.1 and 3.x releases, local tarballs or source trees | libcrypto and libssl export lists and public headers, no C toolchain needed |

## Request and result

The [Go interface](../internal/adapter/adapter.go) takes a context and a request.

```go
type Adapter interface {
    Inventory(context.Context, Request) (coverage.Inventory, error)
}
```

The request includes the library descriptor, language, requested version,
inventory namespaces, optional local artifact, artifact cache, optional saved
inventory, and diagnostic writer. The descriptor comes from the scope profile: its
`library` id, its `artifact`, and its `adapter`, which defaults to the manifest
language. Inventory namespaces come from the profile's package decisions that apply
to the requested version; decisions bounded to other releases with `since` and
`until` are dropped before the adapter runs. Cancellation must stop downloads and
helper processes. Diagnostics go to the writer; stdout belongs to CLI results.

The result must validate against
[api-inventory.schema.json](../schemas/api-inventory.schema.json). The schema
accepts v1 through v4 inventories. The same document is written by `--save-inventory`
and read by `--inventory`.

| Field | Meaning |
| --- | --- |
| `schemaVersion` | Contract version: `4` for OpenSSL, `3` for Python, `1` for the other built-in adapters |
| `language` | Matches the rule manifest and profile; selects matching semantics |
| `library.id`, `library.version` | Library identity and inspected release |
| `adapter.name`, `adapter.version` | Inventory producer and its normalization version |
| `runtime.name`, `runtime.version` | Runtime used for inspection, since runtime changes can affect API visibility |
| `artifactVersion`, `artifactSha256` | Release reported by the artifact and SHA-256 of its exact bytes |
| `namespaceSeparator` | Namespace boundary, e.g. `.` for Java or `/` for Go import paths |
| `namespaces` | Scope actually inspected, with an explicit recursion flag |
| `universalTypes` | Broad root types that must not turn arbitrary methods into factory candidates |
| `symbols` | All artifact type/module symbols, including symbols outside inspected namespaces |
| `hierarchy` | Direct ancestry by canonical type ID, including external parameter and return types |
| `types` | Public type/module owners with namespace, abstract/interface/enum flags, and `module` for Python modules, Go packages and C libraries |
| `members` | Public callable signatures under their usable receiver/owner |
| `aliases` | Optional further public names of a symbol, such as Python re-exports and Go type aliases |
| `directMembers` | Optional since v2: module functions available by qualified name when explicitly listed in a profile |
| `unresolvedAliases` | Optional since v2: map from exported names to external targets with no known signature |

The fixture [api-inventory.json](../testdata/api-inventory.json) is a complete
example. Schema versions and adapter versions are separate. A changed document
shape requires a new schema version; changed ecosystem normalization can require
a new adapter version. Unknown schema versions fail validation.

The Python adapter keeps direct functions separate from ordinary exports so
saved inventories can be reused across profiles. An explicit `methods` entry
can select a function omitted from `__all__` or a sibling `.pyi`. Stub
signatures take precedence. Additional definitions come from the `.py` syntax
tree and do not change wildcard imports. External aliases carry no callable
signature and never participate in rule matching.

For Python `**kwargs: Unpack[Options]`, the adapter expands a statically known
`TypedDict` into keyword-only parameters. Each key follows its declaring
dictionary's `total` setting unless `Required` or `NotRequired` overrides it.
`Optional[T]` permits `None` as a value and does not make the key optional.
When the key set is unknown, `variadicKeywords` records an open `**kwargs`.
Rules that depend on an undeclared keyword, and their follow-up rules, need
review. An unrestricted `any` rule still matches.

### CPython hashlib

CPython installs the named digest constructors at runtime. The Python adapter
runs an embedded helper with `-I -S` and imports only trusted standard-library
modules. It reads `inspect.signature` for each public callable in `hashlib`,
including functions available by qualified name but omitted from `__all__`.
An unreadable signature fails inspection. The helper calls no digest functions.

The static Python analyzer reads the resulting stub. The artifact checksum
covers the exact CPython release and the sorted declarations. Replaying a
saved inventory requires the same runtime snapshot. Select the interpreter
with [the runtime environment variables](profiles.md#cpython-hashlib);
`--artifact` is rejected. PyPI archives and local packages remain static inputs.

### OpenSSL public declarations

The `cpp` adapter intersects live `FUNCTION` records in `util/libcrypto.num`
and `util/libssl.num` with declarations in `include/openssl/*.h` and `*.h.in`.
The export list determines which module owns each function. The adapter reads
prototypes and expands declaration macros such as `DECLARE_ASN1_FUNCTIONS` and
`DECLARE_PEM_rw` from the headers, without running a compiler, Perl, or the
release's build scripts. `NOEXIST` and variable records supply no function
signatures. A full recursive inspection lists exports without public
declarations on stderr. Malformed exports and conflicting signatures fail
inspection. The release surface spans build configurations.

In 1.1, `DEPRECATEDIN_*` can wrap a whole prototype. The adapter recovers
that declaration and retains the export conditions. For ASN.1 items that
can be either variables or functions it reads the `EXPORT_VAR_AS_FUNCTION`
declaration, with the platform condition recorded on the function.

Inventory v4 groups functions under `libcrypto` and `libssl`. Each module's
namespace is its name. `namespaces` lists inspected public headers, plus the
recursive scope when requested. Each static `function` has `headers` listing
its declaring paths. Raw `byPackage` groups functions by header, while
`algorithms.byPackage` groups scores by module. `conditions` stores feature and deprecation tokens
such as `EC` and `DEPRECATEDIN_3_0`; `platforms` stores restrictions such as
`!VMS`. Both are omitted when empty. Types retain C spelling without parameter
names. `void` denotes an empty parameter list and `...` sets `variadic`.

Function-like aliases that call a live export directly or through another
wrapper have `macro: true`, their own name and arity, and `*` for unknown
parameter and return types. Wrappers declared in SSL/TLS headers belong to
`libssl` even if they call `libcrypto` helpers. A real export takes precedence. Object-like
aliases and declaration generators do not add entry points.
See the [TLS profile example](profiles.md#openssl-libssl).

## Normalization rules

- Names are canonical symbol IDs in the ecosystem's own spelling: Java binary
  names, Python import paths, Go `importpath.Type`, and .NET metadata full names.
  The core normalizes them to the detector's spelling during matching (see below).
  The core uses the explicit namespace on each type rather than splitting its ID.
- Include publicly usable types only. An inaccessible enclosing type makes a
  nested type inaccessible. Record abstract/interface/enum flags so scope
  selection can explain exclusions. Unsupported flags are false for other owners.
- Include inherited callable APIs under the public owner where a caller can use
  them. `declaredBy` records the declaration origin. Exclude synthetic/bridge
  duplicates and universal root-object methods in the adapter.
- `kind` is `constructor`, `method`, `function`, or `variable`. Constructors use
  the rule manifest's `<init>` name. Free functions and package-level values use
  their module or package as owner. Go struct literals are constructors whose
  parameters are the exported fields.
- `parameters` contains canonical declared types in order. Python unions are
  written `A | B`; every alternative needs its own hierarchy record. Python
  `Literal` annotations use the types of their values: `Literal["binary", "der"]`
  becomes `str`, while `Literal[0, False]` becomes `int | bool`. Unresolved
  values keep `typing.Literal` rather than matching every type. `static` and
  `returnType` are required for methods, functions, and variables.
- `parameterDetails`, aligned with `parameters`, records names, optionality, and
  keyword-only binding where the ecosystem has them. `variadic` marks members
  accepting further positional arguments. `variadicKeywords` (v3) independently
  marks members accepting additional keywords with unknown names.
- Every public owner appears in `symbols`, `types`, and `hierarchy`. Every
  referenced hierarchy parent has a hierarchy entry; leaf types have `[]`.
  Ancestry must be acyclic. Callable declaring, parameter, and return types must
  also have hierarchy records, including primitive/void leaves.
- If a callable is intentionally unusable, retain it with an `exclusion` reason.
  Broader semantic exclusions and algorithm classifications belong in profiles.
- Namespace inventories must be complete for their declared scope. The adapter
  may inspect a broader scope than requested and must record that actual scope.

## Matching semantics by language

Detector languages compare calls differently. The core reproduces the expected
comparison for the inventory language. The selected semantics are recorded in
the report's `metadata.matchingSemantics`.

| Language | Owners | Arguments | Follow-up rules |
| --- | --- | --- | --- |
| Java | Nominal; non-exact owners include subtypes | Erased types with ancestry; narrower rule types are review | Receiver rules stay on the matched owner |
| Python | Exact qualified names; `Module.Class(...)` reaches constructors; a function name stands for its return type | `.*` prefix wildcards; unresolved values make mismatches review; keywords bind by name | Unrestricted, as the detector traces values by name |
| Go | Full import paths when both sides have one (`crypto/hkdf` differs from `golang.org/x/crypto/hkdf`), else package names; pointers ignored | Package-name types; no overloading, so mismatches are review | Unrestricted |
| C# | Simple type names as written in source; no subtype matching for named receivers | Keyword aliases (`int`), argument categories, named and optional binding; known category clashes are rejected | Receiver rules apply to the factory's result type and its subtypes |
| C/C++ (`cpp`) | `<global>` or `*` matches free functions; empty owners are skipped | Ordered `*` arguments match by count, including variadic tails; typed or named arguments require review | Unrestricted |

A Python rule parameter can name a module that produces the argument. For
example, a rule expecting `pkg.keys` can match a parameter declared as `Key`
if one of that parameter's selected child rules matches `pkg.keys.generate`
and the function returns `Key`. The child signature must match independently.
A shared module prefix or an unknown return type is insufficient evidence.

The matcher estimates declaration compatibility only. Returning a normalized
inventory alone does not prove that all language-specific call semantics are
supported by the detector.

## Failures and cache reuse

Return a complete inventory or an error. Failed downloads, missing dependencies,
reflection or parse failures, unsupported formats, incompatible saved inventory
versions, and an unverified release must fail measurement. Partial inventories
must not silently reduce the denominator. Python compiled modules without stubs
are reported on stderr because their API cannot be read statically.

Before reusing saved metadata, the shared `adapter.Verify` binds it to the
requested language, adapter, library ID, version, artifact checksum, and
namespace coverage. Exact scope can reuse a recursive inventory of its parent
namespace. Recursive scope cannot reuse an exact-only inventory. Source
directories are identified by a digest of their source files. The CLI also checks
that all profile packages were inventoried, including when `inventoryPackages`
overrides acquisition scope.

Downloads are published to the cache only after verification: JAR manifests,
PyPI SHA-256 digests, Go module zip layout, Go release `VERSION`, and NuGet
`.nuspec` metadata, and OpenSSL's published SHA-256 digest.

For `openssl`, the adapter downloads `openssl-<version>.tar.gz` and its
`.sha256` from the GitHub release of `openssl/openssl`. Tags use underscores
for 1.1 (`OpenSSL_1_1_1w`) and dots for 3.x (`openssl-3.6.0`). The adapter
verifies the archive before caching and rechecks the digest on cache hits.
The [1.1.1r tag](https://github.com/openssl/openssl/tree/OpenSSL_1_1_1r)
has no published archive and checksum pair. Use `measure` or `review` with
`--artifact` for that release; `check` requires downloadable releases.

A local `--artifact` works offline: a tarball is checked against an adjacent
`.sha256` when present, and a tree digest covers the version source, export
lists and public header sources. `util/libcrypto.num` is always
required, including for TLS wrappers. TLS headers and recursive inspection
also require `util/libssl.num`. Reuse an inventory with the original tarball
or tree via `--inventory` and `--artifact`. The `cpp` adapter is now v2.
Regenerate v1 adapter inventories with `--save-inventory` and no `--inventory`:
they could list `ssl.h` without having inspected libssl.

For a PyPI release, cribrate skips yanked files and prefers Python 3 wheels:
universal first, then `abi3`, then other platform wheels. Static inspection
works across platforms. If no such wheel is available, cribrate looks for a
`.tar.gz` or `.zip` sdist with modules under `src/`, at the root, or under
`lib/`. Filename order breaks ties. If a requested module cannot be parsed
with Python 3, inspection fails rather than substituting another release.

## Version interpretation

| Adapter | Requested version | Verified against |
| --- | --- | --- |
| `java` (Maven) | Numeric release, trailing zeros equivalent | `Implementation-Version`, `Bundle-Version`, Maven `pom.properties`, else the downloaded coordinates |
| `java` (JDK) | Feature release such as `21` | `Runtime.version()` of the JDK in `JAVA_HOME_<release>`, else `JAVA_HOME`; updates match |
| `python` (PyPI) | PEP 440 release such as `46.0.3` | `Version` in wheel `METADATA` or sdist `PKG-INFO` |
| `python` (CPython) | Final `3.x.y` | Exact `sys.version_info` of the selected CPython interpreter |
| `go` (std) | Go release such as `1.24.0` | `VERSION` in the source release or GOROOT |
| `go` (module) | Module version such as `v0.45.0` | Module proxy path and `go.mod` module path |
| `csharp` | NuGet version such as `9.0.0` | `.nuspec` version |
| `cpp` | OpenSSL `1.1.0` through `1.1.0l` or `1.1.1` through `1.1.1w` | `OPENSSL_VERSION_NUMBER` and `OPENSSL_VERSION_TEXT` in `include/openssl/opensslv.h` must agree on the exact final release, including its [patch letter](profiles.md#openssl-release-boundaries) |
| `cpp` | Stable OpenSSL `3.x.y`, for example `3.6.0` | Exact `MAJOR`, `MINOR`, and `PATCH` in `VERSION.dat`, without prerelease or build tags |

## Profile-declared artifacts

Detector libraries do not always correspond to one artifact. Go rules can cover
the standard library and `golang.org/x/crypto`, and JCA, JSSE, and SecureRandom
platform rules target JDK modules. A profile's `artifact` declares which
artifact it measures:

```json
"artifact": {
  "ecosystem": "maven",
  "coordinates": "org.dcm4che:dcm4che-net",
  "repository": "https://www.dcm4che.org/maven2",
  "dependencies": ["org.dcm4che:dcm4che-core@5.36.0"]
}
```

`ecosystem` is `maven`, `jdk`, `pypi`, `cpython` (coordinates `hashlib`),
`go`, `nuget`, or `openssl` (coordinates
`openssl/openssl`). `repository` changes the
Maven repository. `dependencies` adds Maven JARs to the inspection class path or
NuGet packages that supply base types. `framework` selects a NuGet target
framework folder; otherwise the newest .NET, then .NET Standard, folder is used.

## Adding an adapter

Implement the interface in `internal/adapter/<name>`, register it in
[`app.Adapters`](../internal/app/measure.go), and add matching semantics for its
language in [semantics.go](../internal/coverage/semantics.go) if it differs from
an existing one. An external-process adapter protocol or dynamic plugin loader can
be added later around the versioned JSON boundary. No detector or profile data
needs to be exposed to ecosystem inspection.
