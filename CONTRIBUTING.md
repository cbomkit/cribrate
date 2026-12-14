# Contributing to cribrate

Issues and pull requests are welcome.

## Development

Use Go 1.23 or newer. The Java adapter tests need JDK 21+, and the Python
adapter tests need Python 3.9+.

```sh
go build -trimpath -o bin/cribrate .
go test ./...
go vet ./...
python3 -m unittest discover -s internal/adapter/python -p 'inventory_test.py'
```

Tests live beside the packages they exercise. Suite checks run offline against
cached Go module and OpenSSL fixtures. Adapter tests build their own fixtures for each
ecosystem. Live Java tests need JDK tools and are skipped otherwise, and the Go
adapter also inventories the local GOROOT.

These variables enable optional tests against real .NET assemblies:

| Variable | Value |
| --- | --- |
| `CRIBRATE_TEST_NUGET` | A NuGet package, such as `microsoft.netcore.app.ref.9.0.0.nupkg` |
| `CRIBRATE_TEST_DOTNET_DLL` | A single .NET assembly |
| `CRIBRATE_TEST_DOTNET_DIR` | A directory whose `*.dll` files are all read |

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
    cpp/                     OpenSSL libcrypto and libssl exports and public headers
    csharp/                  NuGet package inspection
      metadata/              ECMA-335 assembly metadata reader
schemas/                     Embedded JSON Schemas
testdata/                    Shared contract fixtures
docs/                        Usage guide, rule manifest, scope profiles, and adapter contract
```

Commands handle arguments, help, and terminal output. The application workflow
coordinates validated inputs, ecosystem adapters, coverage calculation, and JSON
publication. The coverage and adapter packages are independent of Cobra.

The core owns rule selection, signature matching, scope decisions, scoring, and
reporting. Adapters only fetch an artifact and return its API inventory, whose
JSON and schema are the public interchange boundary.

To support a new ecosystem, follow
[Adding an adapter](docs/adapters.md#adding-an-adapter).

## Verifying a release

`go install github.com/cbomkit/cribrate@vX.Y.Z` embeds the module version.
Go 1.24 and newer also identify a clean tagged Git checkout automatically.
There is no release number to bump in source.

On a clean release tag, verify the binary before publishing:

```sh
tag=$(git describe --tags --exact-match)
go build -trimpath -o bin/cribrate .
CRIBRATE_TEST_RELEASE="$tag" go test -count=1 ./cmd -run '^TestReleaseVersion$'
```

For a Go 1.23 source build, replace the build command with:

```sh
go build -trimpath -ldflags "-X github.com/cbomkit/cribrate/internal/app.sourceVersion=$tag" -o bin/cribrate .
```

CI runs the same check on `v*` tags. It compares `--version`, a freshly
generated baseline and a measurement report with the tag using an offline suite.

## Commits

Commits follow [Conventional Commits](https://www.conventionalcommits.org/),
such as `feat: ...`, `fix: ...`, or `chore: ...`.
