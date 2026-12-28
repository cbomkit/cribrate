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

For OpenSSL's C functions, see [libcrypto](#openssl-libcrypto) and
[libssl](#openssl-libssl).
Native calls through a managed API, such as Windows SSPI through C# P/Invoke,
may still need a hand-written [API inventory](adapters.md#request-and-result)
supplied through `--inventory` and `--artifact`.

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

## CPython hashlib

Use `"language": "python"` and
`"artifact": {"ecosystem": "cpython", "coordinates": "hashlib"}` for the
standard library. Set `library` to the manifest's Python platform ID.
Select the `hashlib` package and list the public functions under the
`hashlib` module's `methods`, including the named constructors you want to score.

Set `CRIBRATE_PYTHON_3_12` to a CPython executable for the 3.12 line, for
example. The fallback is `CRIBRATE_PYTHON`, then `python3`. Each reviewed
release must match the interpreter's full version, including the patch.
Use a build with inspectable signatures (tested with CPython 3.11 to 3.15).
The available functions can depend on the interpreter's OpenSSL build.

## OpenSSL libcrypto

The `cpp` adapter measures global C calls against stable OpenSSL 1.1 and 3.x releases.
The [example profile](../testdata/openssl-evp-digest.json) and
[fixture manifest](../testdata/cpp.json) can be run from a cribrate checkout:

```sh
cribrate measure --rules testdata/cpp.json --profile testdata/openssl-evp-digest.json \
  --version 3.6.0 --output report.json --save-inventory openssl-api.json
jq '.algorithms.types[].entryPoints[] | {name, status}' report.json
```

Use `"language": "cpp"`, `"library": "openssl"` and
`"artifact": {"ecosystem": "openssl", "coordinates": "openssl/openssl"}`.
Use public header paths as packages, for example
`{"name": "include/openssl/evp.h", "recursive": false}`. A template such as
`x509.h.in` is selected as `include/openssl/x509.h`. To inspect all headers,
use `{"name": "include/openssl", "recursive": true}`. A missing header is an
error. A header with no public functions or aliases appears in `emptyPackages`.

List entry points in `explicitTypes.libcrypto.methods` with `methodsOnly: true`.
Include or omit callable macros and functions with feature, platform or
deprecation conditions by name. A function declared in several headers counts
once if any declaring header is selected and not excluded. `inventoryPackages`
can include additional headers for rule follow-ups and raw diagnostics. A listed
method found only outside the selected headers still appears in `missingMethods`.

The example reports **100% recognized, 0% complete**: the single `libcrypto`
module has a match for `EVP_MD_fetch`, and `EVP_get_digestbyname`, `EVP_Q_digest`
and `EVP_sha256` are partial gaps. `check` tracks each entry point separately,
so adding another match is a gain even when the headline percentage stays flat.

### OpenSSL release boundaries

The [versioned EVP profile](../testdata/openssl-evp-versions.json) and
[fixture rules](../testdata/cpp-evp-versions.json) use the same release
boundaries for the public API and the detector's rule sets. To measure all
five reviewed releases and save a report for each:

```sh
cribrate check --rules testdata/cpp-evp-versions.json \
  --profiles testdata/openssl-evp-versions.json --baseline evp-baseline.json \
  --reports evp-reports --update
```

| OpenSSL | In-scope methods | Rules selected / dropped |
| --- | --- | --- |
| 1.1.0, 1.1.0l | `EVP_sha256`, `EVP_get_digestbyname` | 2 / 3 |
| 1.1.1, 1.1.1w | Both above plus `EVP_sha3_256` | 3 / 2 |
| 3.0.0 | All three plus `EVP_MD_fetch`, `EVP_Q_digest` | 5 / 0 |

For example, `{"name": "EVP_sha3_256", "since": "1.1.1"}` keeps SHA-3 out
of the score and drift report on 1.1.0l. Moving the `Since111` rule set's
lower bound to `3.0` and rerunning `check` without `--update` loses that entry
point on 1.1.1 and 1.1.1w. A 3.x-only comparison would miss the regression.

For `cpp` with library `openssl`, a letter is a patch after the base release:
`1.1.0 < 1.1.0l < 1.1.1 < 1.1.1a < 1.1.1w < 3.0.0`. This order applies to
rule and profile bounds, review and baselines. Reviewing a base release does
not mark its patches as reviewed.

## OpenSSL libssl

Use the same `openssl` library, artifact and `cpp` language as for libcrypto.
Select `include/openssl/ssl.h` for `ssl.h.in` and list the TLS entry points
under `explicitTypes.libssl.methods`. The [TLS profile](../testdata/openssl-tls.json)
and [fixture rules](../testdata/cpp-tls.json) exercise three functions and
two callable macros:

```sh
cribrate measure --rules testdata/cpp-tls.json --profile testdata/openssl-tls.json \
  --version 3.6.0 --output tls.json
jq '.algorithms.types[].entryPoints[] | {signature, status}' tls.json
```

The fixture matches `TLS_client_method()`, `SSL_CTX_new`, `SSL_new`, and the
two-argument `SSL_CTX_set_min_proto_version` macro. The five-argument
`SSL_get_ex_new_index` macro is a partial gap in `libssl`, even though it calls
`CRYPTO_get_ex_new_index` in `libcrypto`.

A profile can select both modules. Each gets one vote, and `check` tracks its
entry points separately. List each method under its own module: `cpp` rejects
nonempty `creationTypes`. To save an inventory for both examples, set
`"inventoryPackages": [{"name": "include/openssl", "recursive": true}]` in a
copy of either profile and run `measure` with `--save-inventory`. Reuse it with
either original profile, `--inventory` and the same `--artifact`. The selected
and excluded headers still determine which methods count for each module.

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
