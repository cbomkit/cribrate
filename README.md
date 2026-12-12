# CBOMkit Coverage CLI

Measure declared crypto-library recognition using a detector's rule manifest,
a library scope profile, and the actual versioned library artifact. The Go
command prints a percentage to stdout and writes detailed gaps as JSON.

Every language module exported by `sonar-cryptography` is supported: Java,
Python, Go, and C#. Built-in adapters inspect Maven JARs and JDK modules, PyPI
wheels and sdists, Go source releases and modules, and NuGet packages. Starter
scope profiles cover each library the detector targets. The core owns rule
selection, signature matching, scope decisions, scoring, and reporting.

## Build

Use Go 1.23 or newer.

```sh
go build -trimpath -o bin/cbomkit-coverage .
bin/cbomkit-coverage --help
```

Schemas and inspection helpers are embedded in the binary. Runtime requirements
depend on the adapter. Saved inventories can be reused without any of them.

| Adapter | Needs at runtime |
| --- | --- |
| `java` | JDK 21+ (`java` on `PATH` or `JAVA_HOME`) |
| `python` | Python 3.9+ (`python3`, or `CBOMKIT_PYTHON`); the package is never imported |
| `go` | Nothing; sources are parsed in the CLI |
| `csharp` | Nothing; assembly metadata is read in the CLI |

The CLI does not need a detector checkout at runtime. The scope profile and
exported rule manifest are supplied as input files.

## Project layout

```text
main.go                      Process entry point and shutdown signals
cmd/
  root.go                    Cobra command tree and execution
  measure.go                 Measurement flags and terminal output
  review.go                  Profile review against a library release
  validate.go                Contract validation command
internal/
  app/measure.go             Measurement and review workflows, adapter registry, publication
  coverage/                  Contracts, rule selection, matching, and scoring
    semantics.go             Per-language matching semantics
    profiles.go, drift.go    Version-bounded profile decisions and drift detection
  adapter/
    adapter.go               Adapter interface and shared download/verification helpers
    java/                    JAR and JDK module inspection
    python/                  Static wheel/sdist inspection through an embedded helper
    golang/                  Go source release and module inspection
    csharp/                  NuGet package inspection
      metadata/              ECMA-335 assembly metadata reader
schemas/                     Embedded JSON Schemas
profiles/                    Library scope profiles
testdata/                    Shared contract fixtures
docs/                        Adapter contract documentation
```

Commands handle arguments, help, and terminal output. The application workflow
coordinates validated inputs, ecosystem adapters, coverage calculation, and JSON
publication. The coverage and adapter packages are independent of Cobra. Tests
live beside the packages they exercise.

## Export detector rules

The exporter belongs to `sonar-cryptography`. Run it in that checkout once per
language module.

```sh
for module in java python go csharp; do
  python3 tools/export-rule-manifest.py --module $module --output target/$module-rule-manifest.json
done
```

Each export contains the module's complete rule graph, a `libraries` catalogue,
and the entry rules of each library. An optional `--library` filter exports a
single library with all its dependencies. The coverage CLI consumes either form.

## Measure a library version

Pick the profile for a library and the manifest of its language module.

```sh
bin/cbomkit-coverage measure \
  --rules /path/to/sonar-cryptography/target/java-rule-manifest.json \
  --profile profiles/bc-lightweight.json \
  --version 1.81 \
  --output output/bcprov-1.81.json
```

The adapter downloads the exact release declared by the profile or manifest and
caches it in `~/.cache/cbomkit-coverage` (`--cache` changes this). Downloads are
verified before publication to the cache. `--artifact` uses a local artifact
instead: a JAR, wheel, sdist, Python or Go source tree, Go module zip, Go source
release, GOROOT, `.nupkg`, or JDK home. `--jar` remains an alias for JARs.

The profile's library ID selects the manifest's entry roots. Cross-library rule
dependencies remain reachable. The adapter checks that the inspected artifact is
the requested release; see [version interpretation](docs/adapters.md#version-interpretation).
SHA-256 identifies the exact bytes used.

## Included profiles

| Profile | Manifest | Library | Artifact | Example version |
| --- | --- | --- | --- | --- |
| `bc-lightweight.json` | java | `bcprov` | `org.bouncycastle:bcprov-jdk18on` | `1.81` |
| `jca.json` | java | `jca` | JDK `java.base` | `21` |
| `ssl.json` | java | `ssl` | JDK `java.base` | `21` |
| `random.json` | java | `random` | JDK `java.base` | `21` |
| `dcm4che.json` | java | `dcm4che` | `org.dcm4che:dcm4che-net` (dcm4che repository) | `5.36.0` |
| `auth-nimbus-jose-jwt.json` | java | `auth` | `com.nimbusds:nimbus-jose-jwt` | `10.11.1` |
| `auth-java-jwt.json` | java | `auth` | `com.auth0:java-jwt` | `4.6.2` |
| `auth-jjwt.json` | java | `auth` | `io.jsonwebtoken:jjwt-api` | `0.13.0` |
| `pyca-cryptography.json` | python | `pyca` | PyPI `cryptography` | `46.0.3` |
| `go-std-crypto.json` | go | `gocrypto` | Go standard library | `1.27.5` |
| `go-x-crypto.json` | go | `gocrypto` | `golang.org/x/crypto` | `v0.45.0` |
| `dotnet-crypto.json` | csharp | `dotnet` | NuGet `Microsoft.NETCore.App.Ref` | `11.0.1` |
| `dotnet-tls.json` | csharp | `dotnettls` | NuGet `Microsoft.NETCore.App.Ref` | `11.0.1` |
| `mailkit.json` | csharp | `mailkit` | NuGet `MailKit` | `4.8.0` |
| `npgsql.json` | csharp | `npgsql` | NuGet `Npgsql` | `10.0.0` |
| `fo-dicom.json` | csharp | `fodicom` | NuGet `fo-dicom` | `5.2.6` |

Profiles declare their artifact, since several detector libraries span multiple
artifacts or ship with a runtime. The `auth` rules, for example, are measured per
SDK. JDK profiles measure the selected runtime (`JAVA_HOME`, or `--artifact` with a
JDK home), so `--version 21` must match it.

The C# `openssl` and `schannel` groups detect native APIs, OpenSSL's C functions
and the Windows SSPI, called through P/Invoke with wildcard receivers. They have
no managed artifact to inspect. Measure them with a hand-written inventory
supplied through `--inventory` and `--artifact`.

Starter profiles are reviewed selections. New public types appear as unclassified
until a profile classifies them, which makes the scope provisional. Each profile
lists the releases it was reviewed against in `reviewedVersions`; see
[profile versions](#profile-versions).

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
bin/cbomkit-coverage review \
  --rules /path/to/sonar-cryptography/target/java-rule-manifest.json \
  --profile profiles/bc-lightweight.json \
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
arguments, failed inspection, and invalid contracts exit with status 2.

## Scope profiles and schemas

Copy a profile to select package paths, recursion, crypto contracts, creation
APIs, and reviewed exclusions. `inventoryPackages` can inspect a broader scope
needed by dependent rules while `packages` chooses which implementations enter
the score. The inventory must cover every selected package.

`typeSelection: "explicit"` scores only `explicitTypes`; other public types are
excluded with a reason. An explicit type's `methods` adds static entry points, and
`methodsOnly` restricts entry points to those methods, as for Go packages and JCA
engines. `artifact` and `adapter` override the manifest's library descriptor.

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
bin/cbomkit-coverage validate scope-profile profiles/go-std-crypto.json
bin/cbomkit-coverage validate api-inventory output/bcprov-1.81-api.json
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
| Version → detector rules | Deferred; reports record `versionAware: false` |

[Rule selection](internal/coverage/selection.go) selects the profile's library
and retains all rules reachable from its roots. The manifest permits optional
declaring rule sets and optional version metadata representing
`@LibraryVersions(library, since, until, note)`, with the same half-open ranges
`[since, until)` used by profiles. Annotation export and filtering are deferred.
That work can be added at the exporter and selection boundaries independently of
adapters.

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
output/help, cache identity, and download failures. Adapter tests build fixtures
for each ecosystem. Live Java tests need JDK tools and skip otherwise; the Go
adapter also inventories the local GOROOT. `CBOMKIT_TEST_NUGET` and
`CBOMKIT_TEST_DOTNET_DLL` enable tests against real .NET packages.
