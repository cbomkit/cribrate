# cribrate

[![Version](https://img.shields.io/github/v/tag/cbomkit/cribrate?sort=semver&label=version)](https://github.com/cbomkit/cribrate/tags)
[![Go version](https://img.shields.io/github/go-mod/go-version/cbomkit/cribrate)](go.mod)
[![License](https://img.shields.io/github/license/cbomkit/cribrate)](LICENSE.txt)

*cribrate* (verb): to sift through a sieve.

**Find out how much of a crypto library your detector actually recognizes.**

cribrate sifts a library's public API through a crypto detector's rules and
reports what falls through. Give it the detector's rules as a
[rule manifest](docs/rule-manifest.md), a scope profile, and a library version.
It fetches that exact release, inventories its public API, and tells you how
much of the library's crypto the rules recognize and which implementations they
miss.

## Features

- **Detector-agnostic.** Any detector that exports its rules as a
  [rule manifest](docs/rule-manifest.md) can be measured.
- **Exact releases.** Downloads the requested version from Maven, PyPI, the Go
  module proxy, go.dev, NuGet, or OpenSSL releases, verifies it, and caches it.
- **Java, Python, Go, C#, and OpenSSL C APIs.** Each language is matched with its own call
  semantics, such as Java subtyping or Python keyword arguments.
- **Version-aware rules.** Rule sets declare the library releases they apply
  to, and only the rules for the measured release are counted.
- **Actionable gaps.** One percentage on stdout and a JSON report of every
  missing or partially covered implementation, down to the entry point.
- **A CI gate.** `check` compares a suite of libraries with a committed
  baseline and fails when a covered entry point loses its rule.
- **Few dependencies.** A single binary. Go, C#, and OpenSSL need no toolchain, and
  Python distributions are read statically. For `hashlib`, cribrate inspects
  the selected CPython runtime's built-in constructors.

## Installation

With Go 1.23 or newer:

```sh
go install github.com/cbomkit/cribrate@latest
```

Or build from source:

```sh
git clone https://github.com/cbomkit/cribrate.git
cd cribrate
go build -trimpath -o bin/cribrate .
```

Schemas and inspection helpers are embedded in the binary. Inspecting Java and
Python artifacts needs a runtime; measuring a saved inventory needs none:

| Language | Needs |
| --- | --- |
| Java | JDK 17+ (`java` on `PATH` or `JAVA_HOME`; `JAVA_HOME_<release>` per measured JDK release) |
| Python | Python 3.9+ (`python3`, or set `CRIBRATE_PYTHON`); for [hashlib](docs/profiles.md#cpython-hashlib), the exact CPython release |
| Go | Nothing |
| C# | Nothing |
| C/C++ (`cpp`, OpenSSL 1.1 and 3.x libcrypto and libssl) | Nothing |

## Quick start

cribrate needs two inputs:

- a **rule manifest** that lists the detector's rules, and
- a **scope profile** that says which part of a library's API the rules should
  recognize.

Say a detector recognizes HKDF from `golang.org/x/crypto`. Its manifest,
`rules.json`, has one rule per function:

```json
{
  "schemaVersion": 1,
  "language": "go",
  "detector": {"name": "my-detector", "revision": "1.0.0", "dirty": false, "ruleSet": "go"},
  "roots": ["hkdf-new", "hkdf-extract", "hkdf-expand"],
  "ruleSets": [
    {"id": "x-crypto", "versions": {"library": "golang.org/x/crypto", "platform": false, "since": null, "until": null, "note": ""}}
  ],
  "rules": [
    {"id": "hkdf-new", "owners": ["golang.org/x/crypto/hkdf"], "names": ["New"], "exactOwner": false, "argumentMode": "any", "parameters": [], "namedParameters": false, "children": [], "declaringRuleSet": "x-crypto"},
    {"id": "hkdf-extract", "owners": ["golang.org/x/crypto/hkdf"], "names": ["Extract"], "exactOwner": false, "argumentMode": "any", "parameters": [], "namedParameters": false, "children": [], "declaringRuleSet": "x-crypto"},
    {"id": "hkdf-expand", "owners": ["golang.org/x/crypto/hkdf"], "names": ["Expand"], "exactOwner": false, "argumentMode": "any", "parameters": [], "namedParameters": false, "children": [], "declaringRuleSet": "x-crypto"}
  ]
}
```

The profile, `profile.json`, expects it to recognize both HKDF and Argon2:

```json
{
  "schemaVersion": 1,
  "name": "golang.org/x/crypto KDFs",
  "library": "golang.org/x/crypto",
  "language": "go",
  "artifact": {"ecosystem": "go", "coordinates": "golang.org/x/crypto"},
  "reviewedVersions": ["v0.45.0"],
  "typeSelection": "explicit",
  "packages": [
    {"name": "golang.org/x/crypto/hkdf", "recursive": false},
    {"name": "golang.org/x/crypto/argon2", "recursive": false}
  ],
  "families": {"Cipher": ["crypto/cipher.Block"]},
  "explicitTypes": {
    "golang.org/x/crypto/hkdf": {"family": "Key derivation", "reason": "HKDF", "methodsOnly": true, "methods": ["New", "Extract", "Expand"]},
    "golang.org/x/crypto/argon2": {"family": "Key derivation", "reason": "Argon2", "methodsOnly": true, "methods": ["Key", "IDKey"]}
  },
  "factoryMethods": [],
  "supportingContracts": [],
  "excludedTypes": {},
  "notes": []
}
```

Measure release `v0.45.0`:

```console
$ cribrate measure --rules rules.json --profile profile.json --version v0.45.0 --output report.json
50.00%
JSON gaps saved to report.json
Rules for golang.org/x/crypto@v0.45.0: 3 selected, 0 dropped by rule-set tags
```

Only the percentage goes to stdout, so scripts can capture it. The report shows
what the rules miss:

```console
$ jq -r '.gaps.missing[].name' report.json
golang.org/x/crypto/argon2
```

## Usage

| Command | Description |
| --- | --- |
| `cribrate measure` | Measure one library release and write a JSON gap report |
| `cribrate check` | Measure a suite of profiles and compare it with a baseline |
| `cribrate review` | List the profile decisions a new library release needs |
| `cribrate validate` | Validate a rule manifest, scope profile, API inventory, or baseline |

Run `cribrate <command> --help` for all flags.

### Measure a library release

```sh
cribrate measure --rules rules.json --profile profile.json --version v0.45.0 --output report.json
```

cribrate downloads the artifact the profile names and caches it in
`~/.cache/cribrate`. Pass `--artifact` to measure a local JAR, wheel, sdist,
`.nupkg`, Go module, OpenSSL tarball, source tree, or JDK home instead. `--save-inventory` keeps
the inspected API, so you can measure later rule exports without inspecting the
release again.

Try the [EVP](docs/profiles.md#openssl-libcrypto) and
[TLS](docs/profiles.md#openssl-libssl) examples from this checkout:

```sh
cribrate measure --rules testdata/cpp.json --profile testdata/openssl-evp-digest.json --version 3.6.0 --output evp.json
cribrate measure --rules testdata/cpp-tls.json --profile testdata/openssl-tls.json --version 3.6.0 --output tls.json
```

The EVP fixture recognizes `EVP_MD_fetch` and leaves three partial gaps in
`libcrypto`. The TLS fixture recognizes four of five `libssl` entry points,
leaving `SSL_get_ex_new_index` in `gaps.partial`.

The [version-bounded EVP example](docs/profiles.md#openssl-release-boundaries)
checks which rules and entry points apply across OpenSSL 1.1.0, 1.1.1 and 3.0.0.

### Gate coverage in CI

Keep one manifest per language in `rules/` and your profiles in `profiles/`.
Record a baseline once, then check every change against it:

```sh
cribrate check --rules rules --profiles profiles --baseline baseline.json --update
cribrate check --rules rules --profiles profiles --baseline baseline.json
```

If a change drops the rule for `hkdf.Expand`, the check fails with status 1:

```text
x-crypto-kdf@v0.45.0    50.00%  baseline   50.00%  regressed: 1 lost
  lost golang.org/x/crypto/hkdf Expand(func() hash.Hash, []byte, []byte)

Coverage regressed: 1 entry point lost, 0 gained
```

`check` measures every reviewed release of every profile. It exits with 1 when
an entry point that a rule covered in the baseline is no longer covered, and
with 2 when the check cannot run. Add `--summary "$GITHUB_STEP_SUMMARY"` for a
Markdown summary in GitHub Actions.

### Review a new library release

```sh
cribrate review --rules rules.json --profile profile.json --version v0.46.0
```

`review` lists new public types without a scope decision and decisions the
release no longer matches. Resolve them, then add the release to the profile's
`reviewedVersions`. With `--strict`, the command fails unless the release is
reviewed and has no open decisions, for use in CI.

### Validate inputs

```sh
cribrate validate rule-manifest rules.json
cribrate validate scope-profile profile.json
```

## How it works

1. **Rules.** The detector exports its rules as a
   [rule manifest](docs/rule-manifest.md). Each rule set is tagged with the
   library or platform and the release range it applies to.
2. **Selection.** cribrate keeps the rules that apply to the measured
   `library@version`.
3. **Inventory.** An ecosystem adapter fetches and verifies the release and
   lists its public types and callables.
4. **Scope.** A [scope profile](docs/profiles.md) decides which public types are
   crypto implementations the rules should recognize.
5. **Score.** Each implementation counts once. It is recognized when a rule
   matches at least one of its entry points: constructors, factories, selected
   static operations, or builders.

The percentage is an estimate based on API declarations. cribrate does not run
the detector, so you still need scenario tests to check what it actually
reports.

## Documentation

- [Usage guide](docs/usage.md): rule selection, scoring, the JSON report, exit
  statuses, baselines, and inventory reuse
- [Rule manifest](docs/rule-manifest.md): the contract a detector exports
- [Scope profiles](docs/profiles.md): profile format, release bounds, and the
  review workflow
- [Adapter contract](docs/adapters.md): the API inventory and how to add an
  ecosystem
- [JSON Schemas](schemas): rule manifest, scope profile, API inventory, and
  coverage baseline

## Contributing

Issues and pull requests are welcome. To build and test:

```sh
go build -trimpath -o bin/cribrate .
go test ./...
go vet ./...
python3 -m unittest discover -s internal/adapter/python -p 'inventory_test.py'
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the project layout and the optional
tests against real .NET packages.

## License

cribrate is licensed under the [Apache License 2.0](LICENSE.txt).
