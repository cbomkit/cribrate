# cribrate

*cribrate* (verb): to sift through a sieve.

`cribrate` sifts a crypto library's public API through a detector's rules and
reports what falls through. It measures declared crypto-library recognition
using a detector's rule manifest, a library scope profile, and the actual
versioned library artifact. The Go command prints a percentage to stdout and
writes detailed gaps as JSON. `check` measures a suite of profiles and compares
it with a committed baseline, so CI can fail on lost coverage.

Every language module exported by `sonar-cryptography` is supported: Java,
Python, Go, and C#. Built-in adapters inspect Maven JARs and JDK modules, PyPI
wheels and sdists, Go source releases and modules, and NuGet packages. The core
owns rule selection, signature matching, scope decisions, scoring, and
reporting. Scope profiles belong to the detector and are supplied at run time;
`sonar-cryptography` keeps its profiles in `coverage/profiles`.

## Build

Use Go 1.23 or newer.

```sh
go build -trimpath -o bin/cribrate .
bin/cribrate --help
```

Schemas and inspection helpers are embedded in the binary. Runtime requirements
depend on the adapter. Saved inventories can be reused without any of them.

| Adapter | Needs at runtime |
| --- | --- |
| `java` | JDK 21+ (`java` on `PATH` or `JAVA_HOME`) |
| `python` | Python 3.9+ (`python3`, or `CRIBRATE_PYTHON`); the package is never imported |
| `go` | Nothing; sources are parsed in the CLI |
| `csharp` | Nothing; assembly metadata is read in the CLI |

The CLI does not need a detector checkout at runtime. The scope profiles and
exported rule manifests are supplied as input files.

## Project layout

```text
main.go                      Process entry point, shutdown signals, and exit status
cmd/
  root.go                    Cobra command tree and execution
  measure.go                 Measurement flags and terminal output
  check.go                   Suite check against a baseline, Markdown summary
  review.go                  Profile review against a library release
  validate.go                Contract validation command
internal/
  app/measure.go             Measurement and review workflows, adapter registry, publication
  app/check.go               Suite measurement and baseline comparison
  coverage/                  Contracts, rule selection, matching, and scoring
    semantics.go             Per-language matching semantics
    profiles.go, drift.go    Version-bounded profile decisions and drift detection
    baseline.go              Coverage baselines and their comparison
  adapter/
    adapter.go               Adapter interface and shared download/verification helpers
    java/                    JAR and JDK module inspection
    python/                  Static wheel/sdist inspection through an embedded helper
    golang/                  Go source release and module inspection
    csharp/                  NuGet package inspection
      metadata/              ECMA-335 assembly metadata reader
schemas/                     Embedded JSON Schemas
testdata/                    Shared contract fixtures
docs/                        Adapter contract and CI integration
```

Commands handle arguments, help, and terminal output. The application workflow
coordinates validated inputs, ecosystem adapters, coverage calculation, and JSON
publication. The coverage and adapter packages are independent of Cobra. Tests
live beside the packages they exercise.

## Export detector rules

The exporter belongs to `sonar-cryptography`, under `coverage/`. Run it in that
checkout once per language module.

```sh
for module in java python go csharp; do
  python3 coverage/export-rule-manifest.py --module $module --output target/$module-rule-manifest.json
done
```

Each export contains the module's complete rule graph. Every rule names the rule
set that declares it, and every rule set carries its `@LibraryVersions` tag: a
library or platform id, whether it is a platform, and a half-open release range
`[since, until)`. Exports from a `sonar-cryptography` without rule-set tags, or
that write platform sets without them, are rejected with a hint to re-export. The
manifest names no artifacts: each profile declares the artifact it measures.

## Measure a library version

Pick the profile for a library and the manifest of its language module. The
examples use the profiles in a `sonar-cryptography` checkout.

```sh
bin/cribrate measure \
  --rules /path/to/sonar-cryptography/target/java-rule-manifest.json \
  --profile /path/to/sonar-cryptography/coverage/profiles/bc-lightweight.json \
  --version 1.81 \
  --output output/bcprov-1.81.json
```

The adapter downloads the exact release of the profile's `artifact` and caches it in `~/.cache/cribrate` (`--cache` changes this). Downloads are
verified before publication to the cache. `--artifact` uses a local artifact
instead: a JAR, wheel, sdist, Python or Go source tree, Go module zip, Go source
release, GOROOT, `.nupkg`, or JDK home. `--jar` remains an alias for JARs.

The adapter checks that the inspected artifact is the requested release; see
[version interpretation](docs/adapters.md#version-interpretation). SHA-256
identifies the exact bytes used.

### Rule selection

Rules are selected exactly as the engine selects them for
`sonar.cryptoScanner.libraries=<library>@<version>`. The profile's `library` names
a `@LibraryVersions` library or platform id, and `--version` its release:

- A rule of a set tagged with the profile's library or platform runs if the
  release lies in the set's range.
- A rule of another platform's set runs, as the selection does not name that
  platform.
- A rule of another library's set never runs.

Like the engine, selection filters the module roots and every rule followed from
a selected rule, so a rule reached only through deselected rules is dropped. The
report's `ruleSelection` records the selected and dropped counts, with dropped
rules per rule set, and stderr summarizes them.

A platform is an API a runtime provides: the JDK, the Go standard library, the
.NET base class library, .NET Framework only APIs, and Windows Schannel. A
profile of a platform names its id (`jdk`, `go`, `dotnet`, ...), and `--version`
is the platform's release: the JDK's feature release (`21`), Go's release
(`1.24`), or the .NET target framework's version (`8` for `net8.0`). Some of a
platform's sets apply only from the release that added their API, e.g. Go 1.24's
`crypto/mlkem`, so measuring `go` at `1.22` drops them. A profile naming an id no
rule set is tagged with is rejected, listing the known ids.

| Language | Libraries | Platforms |
| --- | --- | --- |
| Java | `bcprov`, `dcm4che`, `spring-security`, `pac4j`, `java-jwt`, `jjwt`, `nimbus-jose-jwt`, `oauth2-oidc-sdk`, `opensaml` | `jdk` (JCA, JSSE, SecureRandom), `servlet`, `jax-rs` |
| Python | `cryptography` | none |
| Go | `golang.org/x/crypto` | `go` (standard library) |
| C# | `mailkit`, `npgsql`, `fo-dicom`, `openssl` | `dotnet` (base class library), `dotnet-framework`, `windows` (Schannel) |

## Scope profiles

A profile selects the part of a library's API that the rules are expected to
recognize. Profiles change with the rules they measure, so they live with the
detector rather than here: `sonar-cryptography` keeps one per measured library
API in `coverage/profiles`, listed in the
[profile catalogue](docs/ci/README.md#profile-catalogue).

Profiles declare their artifact, since a library's rules and artifacts do not map
one to one: the JCA, JSSE, and SecureRandom rules are platform rules measured
against JDK modules, and the Go rules span the standard library and
`golang.org/x/crypto`. JDK profiles measure the selected runtime (`JAVA_HOME`, or
`--artifact` with a JDK home), so `--version 21` must match it.

The C# OpenSSL and Schannel rules detect native APIs, OpenSSL's C functions and
the Windows SSPI, called through P/Invoke with wildcard receivers. They have no
managed artifact to inspect. Measure them with a hand-written inventory supplied
through `--inventory` and `--artifact`, using `library: "openssl"` for OpenSSL and
`library: "windows"` for Schannel.

Profiles are reviewed selections. New public types appear as unclassified
until a profile classifies them, which makes the scope provisional. Each profile
lists the releases it was reviewed against in `reviewedVersions`; see
[profile versions](#profile-versions).

## Check a profile suite in CI

`check` measures every release in each profile's `reviewedVersions` and compares
the result with a committed baseline file:

```sh
bin/cribrate check \
  --rules /path/to/sonar-cryptography/target/rule-manifests \
  --profiles /path/to/sonar-cryptography/coverage/profiles \
  --baseline /path/to/sonar-cryptography/coverage/baseline.json
```

`--rules` and `--profiles` take files or directories and can repeat; each profile
uses the manifest of its language. A regression is an entry point that a rule
covered in the baseline, that is still in scope, and that no rule covers now.
Profile scope edits change the percentage without being regressions.

| Exit status | Meaning |
| --- | --- |
| 0 | No coverage was lost |
| 1 | Coverage failed the `--fail-on` policy: `regression` (default), `change`, or `never` |
| 2 | The check could not run |

`--update` rewrites the baseline with the measurement, and `--save` writes it to
another file. Only `--update` accepts a missing or invalid baseline, so a gating
check cannot pass by deleting it. `--output` writes the comparison as JSON,
`--summary` appends a Markdown summary such as to `$GITHUB_STEP_SUMMARY`, and
`--reports` writes the full report of every measurement. The baseline contains
no timestamps or revisions, so unchanged coverage rewrites identical bytes.

[docs/ci](docs/ci/README.md) describes the `sonar-cryptography` integration and
contains a draft workflow that fails pull requests on lost coverage and commits
improved baselines from the main branch.

## Profile versions

A profile's decisions describe a library's public API, which changes between
releases. A single profile covers a library's history:

- `reviewedVersions` lists the releases whose API the profile was checked against.
  Measuring another release succeeds but is reported as unreviewed, with the
  nearest reviewed release, in `profileReview` and on stderr.
- `since` and `until` limit a package, explicit type, exclusion, or factory method
  to the half-open release range `[since, until)`, matching the rule manifest's
  `@LibraryVersions` convention. An exclusion with bounds is an object; without
  bounds it stays a plain reason string.

```json
"excludedTypes": {
  "org.bouncycastle.pqc.crypto.sphincsplus.SPHINCSPlusParameters": {"reason": "Parameter carrier", "until": "1.84"},
  "org.bouncycastle.crypto.kems.mlkem.MLKEMEngine": {"reason": "Internal engine", "since": "1.84"}
}
```

Measurement uses only the decisions that apply to the requested release. Removing
a type in a later release therefore bounds its decision instead of deleting it,
and earlier releases keep their scope. Compare coverage across releases only when
each is reviewed, so the percentage reflects detector changes rather than drift.

`review` lists the decisions a release needs:

```sh
bin/cribrate review \
  --rules /path/to/sonar-cryptography/target/java-rule-manifest.json \
  --profile /path/to/sonar-cryptography/coverage/profiles/bc-lightweight.json \
  --version 1.86
```

It reports new public types without a decision (with their creation APIs),
selected and excluded types the release no longer contains, listed methods it
does not declare, package scopes without types, unused factory names, and absent
contracts. Bound each change with `since` or `until`, rerun until no drift
remains, then add the release to `reviewedVersions`. `--strict` exits with an
error unless the release is reviewed and drift-free, for use in CI. `--output`
writes the review as JSON. Measurement reports the same drift in
`algorithms.drift`.

`bc-lightweight.json` is reviewed for Bouncy Castle 1.81 through 1.85.2. Between
those releases its scope grows from 360 to 403 implementations, including
Owl and RSA blind signatures in 1.85; types added and removed in 1.84 and 1.85
carry bounds.

## What the percentage means

Each selected implementation counts once: a public concrete type, an abstract
type with explicit static factories, or a Python module or Go package with listed
functions. It is recognized when at least one of its entry points has a
compatible rule. Entry points are constructors, configured factories, explicitly
selected static operations or package functions, and configured builders.
Overloads and lifecycle calls such as `update` and `reset` do not increase the
headline denominator.

Missing entry points on recognized implementations appear as partial gaps. The
report also includes a separate percentage for implementations whose entry
points are all covered, plus raw signature diagnostics. These are estimates from
declarations. Scanner execution, parameter extraction, and CBOM correctness need
scenario tests.

Matching follows the detector's semantics for the language: Java hierarchy-aware
owners, Python qualified names with wildcard and keyword binding, Go package
names, and C# simple names with argument categories. The report records the
semantics in `metadata.matchingSemantics` and lists language-specific limitations.

## JSON output

- `coveragePercent` is the numeric percentage printed to stdout.
- `gaps.missing` lists implementations with no matched entry point.
- `gaps.partial` lists recognized implementations with uncovered entry points.
- `gaps.review` lists uncertain signature compatibility.
- `gaps.unclassified` lists public types still requiring a scope decision.
- `algorithms.byFamily` and `algorithms.byPackage` contain grouped counts.
- `algorithms.selection` records each public type's inclusion or exclusion reason.
- `algorithms.drift` lists profile decisions that do not match the measured release.
- `profileReview` states whether the profile was reviewed for the measured release
  and names the nearest reviewed release.
- `unresolvedOwners` lists rule owners absent from the inventory, often APIs newer
  than the measured release.
- `ruleSelection` records the policy and selected library/version.
- `metadata` identifies the detector revision, artifact checksum, input checksums,
  adapter, inspection runtime, matching semantics, and CLI version.

Empty denominators produce `N/A` on stdout and JSON `null`. Unclassified types
make the scope provisional and produce a notice on stderr. Operational logs and
errors also go to stderr. Successful measurements exit with status 0; invalid
arguments, failed inspection, and invalid contracts exit with status 2. Only
`check` uses status 1, for coverage that fails its policy.

## Profile format and schemas

Copy a profile to select package paths, recursion, crypto contracts, creation
APIs, and reviewed exclusions. `inventoryPackages` can inspect a broader scope
needed by dependent rules while `packages` chooses which implementations enter
the score. The inventory must cover every selected package.

`typeSelection: "explicit"` scores only `explicitTypes`; other public types are
excluded with a reason. An explicit type's `methods` adds static entry points, and
`methodsOnly` restricts entry points to those methods, as for Go packages and JCA
engines. `artifact` declares the measured artifact and `adapter` overrides the
manifest language's adapter.

All four public documents have bundled Draft 2020-12 JSON Schemas.

- [Rule manifest](schemas/rule-manifest.schema.json)
- [Scope profile](schemas/scope-profile.schema.json)
- [API inventory](schemas/api-inventory.schema.json)
- [Coverage baseline](schemas/coverage-baseline.schema.json)

The CLI validates manifests and profiles before acquisition and validates adapter
inventories before scoring. Graph references, type identities, member owners,
namespace coverage, and inheritance cycles receive additional checks. Validation
uses the embedded schemas offline. Document `$schema` values never trigger fetches
and are not compared, so documents written before the rename to cribrate, with
`urn:cbomkit:coverage:*` identifiers, remain valid.

```sh
bin/cribrate validate rule-manifest /path/to/rules.json
bin/cribrate validate scope-profile /path/to/sonar-cryptography/coverage/profiles/go-std-crypto.json
bin/cribrate validate api-inventory output/bcprov-1.81-api.json
bin/cribrate validate coverage-baseline /path/to/sonar-cryptography/coverage/baseline.json
```

## Ecosystem adapters

The [adapter contract](docs/adapters.md) defines the request, versioned inventory,
normalization rules, per-language matching semantics, failure behavior, and the
steps for adding an adapter. The public interchange boundary is the inventory
JSON and its schema.

## Versioning boundary

Three version relations connect a measurement to its inputs:

| Relation | State |
| --- | --- |
| Version → artifact | `--version` selects and verifies the exact release |
| Version → profile | Bounded decisions and `reviewedVersions`; see [profile versions](#profile-versions) |
| Version → detector rules | Rule-set `@LibraryVersions` tags; see [rule selection](#rule-selection) |

Profile bounds and rule-set tags use the same half-open ranges `[since, until)`,
so a release is inside or outside both in the same way.

## Reuse a library inventory

Add `--save-inventory output/bcprov-1.81-api.json` to a measurement. Reuse it with
`--inventory output/bcprov-1.81-api.json --artifact /path/to/original.jar`. The
adapter checks identity, version, checksum, and namespace coverage. A saved
inventory can be measured against a new rule manifest without running inspection
again. JDK inventories are bound to the runtime's release file instead of an
archive.

The Java adapter also imports the previous Python PoC's unversioned Java inventory
format after checking its checksum. Saving it writes the new v1 contract.

## Tests

```sh
go test ./...
go vet ./...
python3 -m unittest discover -s internal/adapter/python -p 'inventory_test.py'
```

Tests cover dependency scopes and cycles, overloads, inheritance, per-language
matching semantics, named-parameter binding, implementation weighting,
factories/builders, JSON gaps, contract failures, atomic publication, CLI
output/help, cache identity, and download failures. Suite checks run offline
against cached Go module fixtures and cover regressions, gains, scope changes,
exit statuses, and baseline stability. Adapter tests build fixtures
for each ecosystem. Live Java tests need JDK tools and skip otherwise; the Go
adapter also inventories the local GOROOT. `CRIBRATE_TEST_NUGET` and
`CRIBRATE_TEST_DOTNET_DLL` enable tests against real .NET packages.
