# Rule coverage in sonar-cryptography CI

This guide describes how `sonar-cryptography` uses `cribrate check` to guard its
detection-rule coverage. Pull requests fail when they lose coverage, and the main
branch records improvements automatically. The profiles and the rule exporter
are in `sonar-cryptography`'s `coverage/` directory
([#662](https://github.com/cbomkit/sonar-cryptography/pull/662)). The files next
to this guide are drafts to copy there.

| Draft | Destination in sonar-cryptography |
| --- | --- |
| [rule-coverage.yml](rule-coverage.yml) | `.github/workflows/rule-coverage.yml` |
| [check-rule-coverage.sh](check-rule-coverage.sh) | `coverage/check-rule-coverage.sh` (executable) |
| Baseline created with `--update` | `coverage/baseline.json` |

## Where things live

Profiles and the baseline belong to the detector. A profile defines which part
of a library's API the rules are expected to recognize, and the baseline records
how much of it they recognize. Both change together with the rules, in the same
pull requests, and are reviewed by the people who write the rules. cribrate
ships no profiles and reads them at run time, like the rule manifests.

```text
sonar-cryptography/
  coverage/
    README.md
    export-rule-manifest.py      Exports a language module's rules
    rule-manifest-exporter/      JVM entry point of the export
    profiles/                    One scope profile per measured library API
    check-rule-coverage.sh       Exports the rules and runs cribrate check
    baseline.json                Committed coverage of every profile release
  .github/workflows/rule-coverage.yml
```

The baseline is generated, so it is never edited by hand. The rule manifests are
build outputs under `target/` and are not committed: the baseline and the
profiles fully describe the expected coverage.

## What is measured

`cribrate check` measures every profile in `coverage/profiles` at every release
in its `reviewedVersions`. Adding a reviewed release to a profile adds it to the
check. A profile without reviewed versions is rejected, so a library has to be
reviewed before it enters the suite. Each measurement is named after its profile
file and release, such as `bc-lightweight@1.85.2`, and uses the rule manifest of
its language.

Library releases are immutable, so a change in coverage has one of these causes:
the rules, the profiles, the cribrate version, or the inspecting toolchains. Two
toolchains affect the measured API: Go build tags of modules such as
`golang.org/x/crypto` follow the Go release that builds cribrate, and the `jca`,
`ssl`, and `random` profiles measure the running JDK. The workflow pins all three
tools. A local `--update` with another Go or JDK release can therefore differ
from CI, so record baselines in CI or with the pinned versions. The Python
inspection reads sources statically; Python 3.9 and 3.15 give identical results.

## When the check fails

Each scored implementation has entry points, such as constructors and
factories. The baseline records which of them a rule covers. Comparing two
measurements classifies every entry point:

| Change | Meaning | Fails the check |
| --- | --- | --- |
| lost | Covered in the baseline, still in scope, no longer covered | yes |
| gained | In scope and uncovered in the baseline, covered now | no |
| scope added or removed | Entered or left the profile's scope | no |

A profile edit that brings new types into scope lowers the percentage without
being a regression, and excluding a type raises it without counting as a gain.
The headline percentage is reported but never decides the result. A measurement
whose profile or release was removed from the suite is reported as removed, and
a new one as added. Neither fails the check, so renaming a profile file or
respelling a release, such as `1.81` as `1.81.0`, hides the losses of that
measurement; review such changes in the diff of `coverage/`.

A missing or invalid baseline fails the check with status 2. Only `--update` may
start from one, so deleting the baseline in a pull request cannot hide a loss.

`--fail-on` selects the policy: `regression` (default), `change` for any
difference from the baseline, including a baseline recorded by another cribrate
version, or `never` to report only.

## Exit status and outputs

| Status | Meaning |
| --- | --- |
| 0 | No coverage was lost |
| 1 | Coverage failed the `--fail-on` policy |
| 2 | The check could not run: invalid input or baseline, failed export or download |

Status 2 never means a regression, so a workflow can tell infrastructure failures
apart. The outputs are written before the status is decided, so a failing check
keeps them. No output may name the baseline file, so only `--update` changes it.

- stdout lists each measurement with its coverage, baseline, and status, and every
  lost entry point.
- `--output comparison.json` holds the comparison: the overall `status`, counts
  of `lost` and `gained` entry points, and per measurement the baseline and current
  summaries with the `lost`, `gained`, `scopeAdded`, and `scopeRemoved` entry points.
- `--summary $GITHUB_STEP_SUMMARY` appends a Markdown table and the lost and gained
  entry points.
- `--save baseline.json` writes the measured baseline to another file, and
  `--update` rewrites `--baseline` itself and exits 0 unless `--fail-on` is given.
- `--reports dir` writes the full `measure` report of every measurement.

## Baseline format

The baseline holds no timestamps, checksums, or detector revisions, so an
unchanged measurement rewrites identical bytes and a commit only appears when
coverage changes. Each scored type is on one line, so the diff of a baseline
commit shows exactly which entry points changed:

```diff
-        "javax.crypto.Mac": {"covered":["getInstance(java.lang.String)","getInstance(java.lang.String, java.lang.String)"],"uncovered":["getInstance(java.lang.String, java.security.Provider)"]},
+        "javax.crypto.Mac": {"covered":[],"uncovered":["getInstance(java.lang.String)","getInstance(java.lang.String, java.lang.String)","getInstance(java.lang.String, java.security.Provider)"]},
```

The schema is [coverage-baseline.schema.json](../../schemas/coverage-baseline.schema.json).
`toolVersion` records the cribrate release that measured it.

## Workflow

| Event | Behavior |
| --- | --- |
| Pull request | Gate on lost coverage. Upload the measured baseline and the comparison as the `rule-coverage` artifact, and write the step summary |
| Push to main | Gate the same way, then commit the measured baseline to main when it differs |

The pull request check runs on the merge commit, so it compares against the
baseline main has now, including changes recorded after the branch was created.

An intended loss, such as a rule removed on purpose, is accepted in the pull
request itself: run `coverage/check-rule-coverage.sh --update` and commit
`coverage/baseline.json`, or commit the `baseline.json` from the artifact. The
loss is then visible in the baseline diff and reviewed with the rule change.
Improvements need no action; the main branch records them after the merge.

Until main records an improvement, the gained entry points are not protected: a
pull request merged in between that loses them again compares against the older
baseline and passes. Runs on main queue rather than cancel each other, so every
push is measured, and the window is the duration of one run. To close it, commit
the improved baseline in the pull request that gains the coverage.

The record job checks that main still points at the measured commit before
pushing, and again if the push is rejected, so an older run never overwrites a
newer baseline. Pushes with the default `GITHUB_TOKEN` do not start other
workflows, which avoids loops but means the bot commit is not checked again; it
changes only the baseline.

If branch protection forbids direct pushes to main, give the job a GitHub App or
fine-grained token that may bypass it, as the `RULE_COVERAGE_TOKEN` secret. A push
with such a token starts the workflows again; the repeated coverage run finds the
baseline current and commits nothing. The alternative is to open a pull request
with the new baseline, as `update-cipher-suites.yml` does, at the cost of a
baseline that lags behind main.

Two pull requests that both commit `coverage/baseline.json` conflict. Resolve the
conflict by rerunning `coverage/check-rule-coverage.sh --update` on the merged
branch, which replaces a baseline with conflict markers, rather than by editing
the file.

## Running locally

```sh
coverage/check-rule-coverage.sh                   # the pull request check
coverage/check-rule-coverage.sh --update          # record coverage after a change
coverage/check-rule-coverage.sh --reports target/coverage/reports   # full gap reports
```

The script exports the four language manifests with Maven, then runs `cribrate
check`; set `CRIBRATE` if cribrate is not on `PATH`. A failed export exits with
status 2, like any other failure to run the check. It needs JDK 21, which is
also the runtime the `jca`, `ssl`, and `random` profiles measure, and Python 3
for the `pyca-cryptography` profile. Downloaded artifacts are cached in
`~/.cache/cribrate`. With a warm cache the complete check takes about 15 seconds
plus about 20 seconds for the Maven export.

## Adopting it

1. Publish cribrate and tag `v0.5.0`, so `go install
   github.com/cbomkit/cribrate@v0.5.0` works in the workflow, or change the
   install step to download a release binary.
2. Copy the two drafts to their destinations, run
   `coverage/check-rule-coverage.sh --update`, and commit the baseline, the
   script, and the workflow in one pull request.
3. Make `Rule coverage / check` a required status check for main.

To bump cribrate, Go, or the JDK, change `CRIBRATE_VERSION`, `GO_VERSION`, or
`JAVA_VERSION` in a pull request of its own and commit the `baseline.json` from
that pull request's `rule-coverage` artifact, which the new versions measured. A
matcher or toolchain change then appears as its own coverage diff.

## Profile catalogue

These profiles were written for the detector's libraries. cribrate bundled them
until 0.4.0; they now live in `sonar-cryptography/coverage/profiles`.

| Profile | Manifest | Library | Artifact | Reviewed |
| --- | --- | --- | --- | --- |
| `bc-lightweight.json` | java | `bcprov` | `org.bouncycastle:bcprov-jdk18on` | 1.81–1.85.2 |
| `dcm4che.json` | java | `dcm4che` | `org.dcm4che:dcm4che-net` (dcm4che repository) | 5.36.0 |
| `auth-nimbus-jose-jwt.json` | java | `nimbus-jose-jwt` | `com.nimbusds:nimbus-jose-jwt` | 10.11.1 |
| `auth-java-jwt.json` | java | `java-jwt` | `com.auth0:java-jwt` | 4.6.2 |
| `auth-jjwt.json` | java | `jjwt` | `io.jsonwebtoken:jjwt-api` | 0.13.0 |
| `jca.json` | java | `platform` | JDK `java.base` | 21 |
| `ssl.json` | java | `platform` | JDK `java.base` | 21 |
| `random.json` | java | `platform` | JDK `java.base` | 21 |
| `pyca-cryptography.json` | python | `cryptography` | PyPI `cryptography` | 46.0.3 |
| `go-std-crypto.json` | go | `platform` | Go standard library | 1.27.5 |
| `go-x-crypto.json` | go | `golang.org/x/crypto` | `golang.org/x/crypto` | v0.45.0 |
| `dotnet-crypto.json` | csharp | `platform` | NuGet `Microsoft.NETCore.App.Ref` | 11.0.1 |
| `dotnet-tls.json` | csharp | `platform` | NuGet `Microsoft.NETCore.App.Ref` | 11.0.1 |
| `mailkit.json` | csharp | `mailkit` | NuGet `MailKit` | 4.8.0 |
| `npgsql.json` | csharp | `npgsql` | NuGet `Npgsql` | 10.0.0 |
| `fo-dicom.json` | csharp | `fo-dicom` | NuGet `fo-dicom` | 5.2.6 |

The `jca`, `ssl`, and `random` profiles select the same platform rules and differ
only in scope, as do `dotnet-crypto` and `dotnet-tls`. The C# OpenSSL and
Schannel rules detect native APIs with no managed artifact, so they have no
profile; measure them with `cribrate measure` and a hand-written inventory.
