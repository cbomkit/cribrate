# Scope profiles

A profile selects the part of a library's API that the rules are expected to
recognize. Profiles change with the rules they measure, so keep them next to
the rules, under the same review, rather than in cribrate. cribrate ships no
profiles and reads them at run time, like rule manifests.

Profiles declare their artifact, since a detector's rule sets and a library's
artifacts do not always map one to one. Rules for the JDK's JCA, JSSE, and
SecureRandom APIs are platform rules measured against JDK modules, and Go rules
can span the standard library and `golang.org/x/crypto`. JDK profiles measure
the JDK selected for the requested feature release: `JAVA_HOME_<release>`, such
as `JAVA_HOME_17`, or `JAVA_HOME_<release>_<arch>` as `actions/setup-java`
exports it, then `JAVA_HOME`, or `--artifact` with a JDK home. `--version 17`
must match the selected JDK, so a check can measure several releases. The
[adapter contract](adapters.md#profile-declared-artifacts) describes the
`artifact` fields.

Rules for native APIs, such as OpenSSL's C functions or the Windows SSPI called
from C# through P/Invoke, have no managed artifact to inspect. Measure them with
a hand-written [API inventory](adapters.md#request-and-result) supplied through
`--inventory` and `--artifact`.

Profiles are reviewed selections. New public types appear as unclassified
until a profile classifies them, which makes the scope provisional. Each profile
lists the releases it was reviewed against in `reviewedVersions`; see
[profile versions](#profile-versions).

## Profile format

Copy a profile to select package paths, recursion, crypto contracts, creation
APIs, and reviewed exclusions. `inventoryPackages` can inspect a broader scope
needed by dependent rules while `packages` chooses which implementations enter
the score. The inventory must cover every selected package.

`typeSelection: "explicit"` scores only `explicitTypes`; other public types are
excluded with a reason. An explicit type's `methods` adds static entry points, and
`methodsOnly` restricts entry points to those methods, as for Go packages and JCA
engines. `artifact` declares the measured artifact and `adapter` overrides the
manifest language's adapter.

For Python modules, list functions called by qualified name in `methods`.
For example, `Crypto.Hash.new` can be called directly even when `new` is absent
from `Crypto.Hash.__all__`. If a stub omits a function signature, cribrate can
read the definition from the sibling `.py` file. Only explicitly listed names
use this additional evidence.

The full format is defined by the
[scope profile schema](../schemas/scope-profile.schema.json), and
[testdata/scope-profile.json](../testdata/scope-profile.json) is a minimal
example.

## Profile versions

A profile's decisions describe a library's public API, which changes between
releases. A single profile covers a library's history:

- `reviewedVersions` lists the releases whose API the profile was checked against.
  Measuring another release succeeds but is reported as unreviewed, with the
  nearest reviewed release, in `profileReview` and on stderr.
- `since` and `until` limit a package, explicit type, exclusion, or factory method
  to the half-open release range `[since, until)`, the same convention as rule-set
  ranges in the [rule manifest](rule-manifest.md#rule-sets-and-release-ranges).
  An exclusion with bounds is an object; without bounds it stays a plain reason
  string.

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

## Review a new release

`review` lists the decisions a release needs:

```sh
cribrate review \
  --rules rules/java.json \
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

When a listed name points outside the distribution, `unresolvedAliases` reports
the name and target (for example, `Crypto.Random.get_random_bytes` →
`os.urandom`). This indicates an unknown signature rather than a missing method.
The alias contributes no signature to the score, keeps the scope provisional,
and requires review under `--strict`.

For example, a Bouncy Castle profile reviewed for 1.81 through 1.85.2 grows from
360 to 403 implementations across those releases. Types added and removed in
1.84 and 1.85 carry bounds, so each release keeps its own scope.

A listed method can be bounded too, for a function a later release adds to a
selected package or type. Write it as an object instead of a name:

```json
"crypto/rsa": {"family": "Asymmetric encryption and signature", "methodsOnly": true,
  "methods": ["EncryptOAEP", {"name": "EncryptOAEPWithOptions", "since": "1.26"}],
  "reason": "RSA key generation, encryption, and signatures"}
```

Earlier releases then neither score the method nor report it as missing.

## Validation

All four public documents have bundled Draft 2020-12 JSON Schemas:

- [Rule manifest](../schemas/rule-manifest.schema.json)
- [Scope profile](../schemas/scope-profile.schema.json)
- [API inventory](../schemas/api-inventory.schema.json)
- [Coverage baseline](../schemas/coverage-baseline.schema.json)

The CLI validates manifests and profiles before acquisition and validates adapter
inventories before scoring. Graph references, type identities, member owners,
namespace coverage, and inheritance cycles receive additional checks. Validation
uses the embedded schemas offline. Document `$schema` values never trigger fetches
and are not compared, so documents written before the rename to cribrate, with
`urn:cbomkit:coverage:*` identifiers, remain valid.

```sh
cribrate validate rule-manifest rules/java.json
cribrate validate scope-profile profiles/go-std-crypto.json
cribrate validate api-inventory bcprov-1.81-api.json
cribrate validate coverage-baseline baseline.json
```
