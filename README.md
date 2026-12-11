# CBOMkit Coverage CLI

Measure declared crypto-library recognition using a detector's rule manifest,
a library scope profile, and the actual versioned library artifact. The Go
command prints a percentage to stdout and writes detailed gaps as JSON.

The first ecosystem adapter inspects Java JARs. A Bouncy Castle lightweight
scope profile is included. The core owns rule selection, signature matching,
scope decisions, scoring, and reporting.

## Build

Use Go 1.23 or newer. Live Java API inspection also needs JDK 21 or newer.
Saved inventories can be reused without Java installed.

```sh
go build -trimpath -o bin/cbomkit-coverage .
bin/cbomkit-coverage --help
```

Schemas and the Java inspection helper are embedded in the binary. The CLI
does not need Python or a detector checkout at runtime. The scope profile and
exported rule manifest are supplied as input files.

## Project layout

```text
main.go                      Process entry point and shutdown signals
cmd/
  root.go                    Cobra command tree and execution
  measure.go                 Measurement flags and terminal output
  validate.go                Contract validation command
internal/
  app/measure.go             Measurement workflow and result publication
  coverage/                  Contracts, rule selection, matching, and scoring
  adapter/
    adapter.go               Ecosystem adapter interface
    java/                    JAR acquisition and public API inspection
schemas/                     Embedded JSON Schemas
profiles/                    Library scope profiles
testdata/                    Shared contract fixtures
docs/                        Adapter contract documentation
```

Commands handle arguments, help, and terminal output. The application workflow
coordinates validated inputs, ecosystem adapters, coverage calculation, and JSON
publication. The coverage and adapter packages are independent of Cobra. Tests
live beside the packages they exercise.

This follows [Cobra's command layout](https://cobra.dev/docs/how-to-guides/working-with-commands/)
and [Go's guidance on internal packages](https://go.dev/doc/modules/layout).
Use `go run . --help` to run directly from the checkout.

## Export detector rules

The exporter belongs to `sonar-cryptography`. Run its command in that checkout.

```sh
python3 tools/export-rule-manifest.py --module java --output target/java-rule-manifest.json
```

This builds the selected detector module and exports its registered rule graph.
An optional `--library bcprov` filter selects a library and retains all its
dependencies. The coverage CLI consumes either a module manifest or a
single-library manifest independently of the exporter and Maven.

## Measure a library version

Run from this project, replacing the manifest path with your detector checkout.

```sh
bin/cbomkit-coverage measure \
  --rules /path/to/sonar-cryptography/target/java-rule-manifest.json \
  --profile profiles/bc-lightweight.json \
  --version 1.81 \
  --output output/bcprov-1.81.json
```

The Java adapter downloads the exact Maven Central artifact declared in the
selected library's manifest entry. Supply `--jar /absolute/path/to/library.jar`
to use an existing artifact. `--cache` changes the download cache, which defaults
to `~/.cache/cbomkit-coverage`. Downloads are published atomically after checking
the archive contains a JAR manifest.

The profile's library ID selects the manifest's entry roots. Cross-library rule
dependencies remain reachable. Java library versions must be numeric, and the
JAR's manifest version must match the requested version. Trailing zero components
are equivalent, so `1.81` matches `1.81.0`. SHA-256 identifies the exact bytes used.

## What the percentage means

Each selected public concrete algorithm implementation counts once. A type is
recognized when at least one configured creation API has a compatible rule.
Constructors, configured factories, explicitly selected static operations, and
configured builders can be creation APIs. Overloads and lifecycle calls such as
`update` and `reset` do not increase the headline denominator.

Missing creation APIs on recognized types appear as partial gaps. The report also
includes a separate percentage for implementations whose creation APIs are all
covered, plus raw signature diagnostics. These are estimates from declarations.
Scanner execution, parameter extraction, and CBOM correctness need scenario tests.

## JSON output

- `coveragePercent` is the numeric percentage printed to stdout.
- `gaps.missing` lists implementations with no matched creation API.
- `gaps.partial` lists recognized implementations with uncovered creation APIs.
- `gaps.review` lists uncertain signature compatibility.
- `gaps.unclassified` lists public types still requiring a scope decision.
- `algorithms.byFamily` and `algorithms.byPackage` contain grouped counts.
- `algorithms.selection` records each public type's inclusion or exclusion reason.
- `ruleSelection` records the policy and selected library/version.
- `metadata` identifies the detector revision, artifact checksum, input checksums,
  adapter, inspection runtime, and CLI version.

Empty denominators produce `N/A` on stdout and JSON `null`. Unclassified types
make the scope provisional and produce a notice on stderr. Operational logs and
errors also go to stderr. Successful measurements exit with status 0; invalid
arguments, failed inspection, and invalid contracts exit with status 2.

## Scope profiles and schemas

Copy `profiles/bc-lightweight.json` to select package paths, recursion, crypto
contracts, creation APIs, and reviewed exclusions. `inventoryPackages` can inspect
a broader scope needed by dependent rules while `packages` chooses which
implementations enter the score. The inventory must cover every selected package.

All three public documents have bundled Draft 2020-12 JSON Schemas.

- [Rule manifest](schemas/rule-manifest.schema.json)
- [Scope profile](schemas/scope-profile.schema.json)
- [API inventory](schemas/api-inventory.schema.json)

The CLI validates manifests and profiles before acquisition and validates adapter
inventories before scoring. Graph references, type identities, member owners,
namespace coverage, and inheritance cycles receive additional checks. Validation
uses the embedded schemas offline. Document `$schema` values never trigger fetches.

```sh
bin/cbomkit-coverage validate rule-manifest /path/to/rules.json
bin/cbomkit-coverage validate scope-profile profiles/bc-lightweight.json
bin/cbomkit-coverage validate api-inventory output/bcprov-1.81-api.json
```

## Ecosystem adapters

The [adapter contract](docs/adapters.md) defines the request, versioned inventory,
normalization rules, failure behavior, and checks for future ecosystem adapters.
The Go [interface](internal/adapter/adapter.go) is small. The public interchange
boundary is the inventory JSON and its schema. The current CLI has one built-in
Java adapter; dynamic plugin loading is a future extension.

## Versioning boundary

[Rule selection](internal/coverage/selection.go) selects the profile's library
and retains all rules reachable from its roots. The requested version selects
the artifact. Reports record `versionAware: false`.

The manifest permits optional declaring rule sets and optional version metadata
representing `@LibraryVersions(library, since, until, note)`, with numeric half-open
ranges `[since, until)`. Annotation export and filtering are deferred. That work
can be added at the exporter and selection boundaries independently of adapters.

Module exports contain `libraries` and `libraryRoots`. Known artifact coordinates
are exported for bcprov and pyca. Other groups can carry null artifact metadata,
which requires a local artifact or metadata supplied during export. Only Java
inventory is currently implemented.

## Reuse a library inventory

Add `--save-inventory output/bcprov-1.81-api.json` to a measurement. Reuse it with
`--inventory output/bcprov-1.81-api.json --jar /path/to/original.jar`. The adapter
checks identity, version, checksum, and namespace coverage. A saved inventory can
be measured against a new rule manifest without invoking Java again.

The Java adapter also imports the previous Python PoC's unversioned Java inventory
format after checking its checksum. Saving it writes the new v1 contract. The
core consumes the validated v1 inventory in both cases.

## Tests

```sh
go test ./...
go vet ./...
```

Tests cover dependency scopes and cycles, overloads, inheritance, named-parameter
review, implementation weighting, factories/builders, JSON gaps, contract failures,
atomic publication, CLI output/help, independent command invocations, cache identity,
and download failures. The live Java
adapter test compiles a small fixture using `javac` and `jar`; it skips when JDK
tools are unavailable.
