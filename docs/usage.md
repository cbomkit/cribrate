# Usage guide

This guide covers how cribrate selects rules, what the percentage means, the
JSON report, and suite checks against a baseline. The examples use a rule
manifest per language in `rules/` and scope profiles in `profiles/`.

## Rule manifests

A detector supplies its rules as one [rule manifest](rule-manifest.md) per
language. Each manifest contains the language's complete rule graph. Every rule
names the rule set that declares it, and every rule set carries a tag: a
library or platform id, whether it is a platform, and a half-open release range
`[since, until)`. Manifests whose rules or rule sets lack these tags are
rejected with a hint to re-export. The manifest names no artifacts: each
profile declares the artifact it measures.

## Measure a library release

```sh
cribrate measure \
  --rules rules/java.json \
  --profile profiles/bc-lightweight.json \
  --version 1.81 \
  --output bcprov-1.81.json
```

The adapter downloads the exact release of the profile's `artifact` and caches
it in `~/.cache/cribrate` (`--cache` changes this). Downloads are verified
before they are published to the cache. `--artifact` uses a local artifact
instead: a JAR, wheel, sdist, Python, Go or OpenSSL source tree, Go module zip,
Go source release, OpenSSL `.tar.gz`, GOROOT, `.nupkg`, or JDK home. `--jar`
remains an alias for JARs.

The adapter checks that the inspected artifact is the requested release; see
[version interpretation](adapters.md#version-interpretation). SHA-256
identifies the exact bytes used.

### Rule selection

Rules are selected as a detector scan for `<library>@<version>` would select
them. The profile's `library` names a library or platform id tagged on a rule
set, and `--version` its release:

- A rule of a set tagged with the profile's library or platform runs if the
  release lies in the set's range.
- A rule of another platform's set runs, as the selection does not name that
  platform.
- A rule of another library's set never runs.

Selection filters the roots and every rule followed from a selected rule, so a
rule reached only through deselected rules is dropped. The report's
`ruleSelection` records the selected and dropped counts, with dropped rules per
rule set, and stderr summarizes them.

A platform is an API a runtime provides, such as the JDK, the Go standard
library, or the .NET base class library. A profile of a platform names its id
(`jdk`, `go`, `dotnet`, ...), and `--version` is the platform's release: the
JDK's feature release (`21`), Go's release (`1.24`), or the .NET target
framework's version (`8` for `net8.0`). Some of a platform's sets may apply only
from the release that added their API, e.g. Go 1.24's `crypto/mlkem`, so
measuring `go` at `1.22` drops them. A profile naming an id no rule set is
tagged with is rejected, listing the known ids.

### Reuse a library inventory

Add `--save-inventory bcprov-1.81-api.json` to a measurement. Reuse it with
`--inventory bcprov-1.81-api.json --artifact /path/to/original.jar`.
The adapter checks identity, version, checksum, and namespace coverage. A saved
inventory can be measured against a new rule manifest without running
inspection again. JDK inventories are bound to the runtime's release file
instead of an archive. For [CPython hashlib](profiles.md#cpython-hashlib),
the adapter checks the installed runtime's release and public signatures
again before reusing the saved inventory.

OpenSSL `cpp` adapter v2 adds [libssl](profiles.md#openssl-libssl) to inventory
schema v4. Regenerate inventories from adapter v1, including libcrypto-only
inventories, with `--save-inventory` and no `--inventory`.

Python adapter v4 records the underlying types of `Literal` values in the
v3 inventory format. Regenerate older Python inventories by running `measure`
with `--save-inventory` and omitting `--inventory`. Entry-point labels include
keyword-only parameter names, open-ended `**kwargs`, and the normalized types.

The Java adapter also imports the previous Python PoC's unversioned Java
inventory format after checking its checksum. Saving it writes the new v1
contract.

## What the percentage means

Each selected implementation counts once: a public concrete type, an abstract
type with explicit static factories, or a Python module, Go package or
[OpenSSL library](profiles.md#openssl-libcrypto) with listed functions.
It is recognized when at least one of its entry points has a
compatible rule. Entry points are constructors, configured factories, explicitly
selected static operations or package functions, and configured builders.
Overloads and lifecycle calls such as `update` and `reset` do not increase the
headline denominator.

Missing entry points on recognized implementations appear as partial gaps. The
report also includes a separate percentage for implementations whose entry
points are all covered, plus raw signature diagnostics. These are estimates from
declarations. Detector execution, parameter extraction, and the correctness of
what the detector reports need scenario tests.

Matching follows the detector's semantics for the language: Java hierarchy-aware
owners, Python qualified names with wildcard and keyword binding, Go package
names, C# simple names with argument categories, and global function names
and arities for `cpp`. The report records the
semantics in `metadata.matchingSemantics` and lists language-specific
limitations. The [adapter contract](adapters.md#matching-semantics-by-language)
describes each language's semantics.

## JSON report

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
errors also go to stderr.

## Check a profile suite

`check` measures every release in each profile's `reviewedVersions` and compares
the result with a committed baseline file:

```sh
cribrate check \
  --rules rules \
  --profiles profiles \
  --baseline baseline.json
```

`--rules` and `--profiles` take files or directories and can repeat; each
profile uses the manifest of its language. A regression is an entry point that a
rule covered in the baseline, that is still in scope, and that no rule covers
now. Profile scope edits change the percentage without being regressions.

`--update` rewrites the baseline with the measurement, and `--save` writes it to
another file. Only `--update` accepts a missing or invalid baseline, so a gating
check cannot pass by deleting it. `--output` writes the comparison as JSON,
`--summary` appends a Markdown summary such as to `$GITHUB_STEP_SUMMARY`, and
`--reports` writes the full report of every measurement. The same cribrate
version and coverage produce identical baseline bytes.

`cribrate --version` prints the tool version recorded in the baseline's
`toolVersion` and each report's `metadata.toolVersion`. A release tag `vX.Y.Z`
appears as `X.Y.Z`. Development builds keep Go's pseudo-version or `+dirty`
suffix when available and otherwise report `devel`. If the baseline was made
with a different version, `check` warns and `--fail-on change` fails. Use
`check --update` to regenerate the baseline after reviewing the differences.

A measurement is named after its profile file and release, such as
`x-crypto-kdf@v0.45.0`. Library releases are immutable, so a change in coverage
comes from the rules, the profiles, the cribrate version, or the inspecting
toolchain: Go build tags follow the Go release that builds cribrate, and JDK
profiles measure the JDK selected for each release (`JAVA_HOME_<release>`, else
`JAVA_HOME`). Pin all of them in CI, and record baselines with the same
versions.

## Exit status

| Status | Meaning |
| --- | --- |
| 0 | Success; for `check`, no coverage was lost |
| 1 | `check` only: coverage failed the `--fail-on` policy, `regression` (default), `change`, or `never` |
| 2 | Invalid arguments or contracts, failed inspection, or a check that could not run |

## Versioning boundary

Three version relations connect a measurement to its inputs:

| Relation | State |
| --- | --- |
| Version → artifact | `--version` selects and verifies the exact release |
| Version → profile | Bounded decisions and `reviewedVersions`; see [profile versions](profiles.md#profile-versions) |
| Version → detector rules | Rule-set release ranges; see [rule selection](#rule-selection) |

Profile bounds and rule-set tags use the same half-open ranges `[since, until)`,
so a release is inside or outside both in the same way.
