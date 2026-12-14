# Rule manifest contract, v1

A rule manifest describes the detection rules of one detector language module:
which calls the rules recognize, how the rules follow each other, and which
library releases each rule applies to. cribrate is independent of any detector.
A detector that writes this document can be measured.

The manifest must validate against
[rule-manifest.schema.json](../schemas/rule-manifest.schema.json), with schema ID
`urn:cbomkit:cribrate:rule-manifest:1`.
[testdata/rule-manifest.json](../testdata/rule-manifest.json) is a minimal
example.

```sh
cribrate validate rule-manifest rules.json
```

## Document

| Field | Meaning |
| --- | --- |
| `schemaVersion` | Contract version, currently `1` |
| `language` | Language of the rules. `java`, `python`, `go`, `csharp`, and `cpp` have built-in adapters and [matching semantics](adapters.md#matching-semantics-by-language) |
| `detector` | `name`, `revision`, `dirty` (uncommitted changes), and `ruleSet` of the exporting detector. Recorded in reports, not interpreted |
| `roots` | IDs of the entry rules, where detection starts |
| `rules` | Every rule reachable from the roots |
| `ruleSets` | Every rule set that declares a rule, with its library tag |

## Rules

A rule recognizes calls to one or more names on one or more owners. Rules form
a graph: a rule's `children` follow on the value the call returns, and a
parameter's `children` follow on the argument.

| Field | Meaning |
| --- | --- |
| `id` | Unique rule ID |
| `owners` | Receiver types, modules, or packages, in the language's spelling; `*` matches any owner |
| `names` | Method or function names; `<init>` is a constructor, `*` matches any name |
| `exactOwner` | Match only the named owners, not their subtypes |
| `argumentMode` | `ordered` compares `parameters` with the declared parameters; `any` accepts any arguments |
| `parameters` | Expected parameters, in order |
| `namedParameters` | Parameters bind by name rather than position, as for Python keywords |
| `children` | Rules that apply to the call's result |
| `declaringRuleSet` | ID of the rule set that declares the rule |
| `context`, `contextProperties` | Optional detector context, recorded and not interpreted |

| Parameter field | Meaning |
| --- | --- |
| `type` | Declared type in the language's spelling |
| `exact` | Match only this type, not its subtypes |
| `name`, `optional` | Parameter name and whether it may be omitted, for named binding |
| `children` | Rules that apply to the argument |
| `factory` | Optional detector value factory, recorded and not interpreted |

Every ID in `roots` and `children` must name a rule. Rule IDs and rule-set IDs
must be unique.

For `cpp`, `owners: ["<global>"]` denotes a free function called by its
unqualified name or with `::`. The function name in `names` is unqualified.
`libcrypto` and `libssl` are inventory groupings, not rule owners. Only `cpp` permits
`owners: []`; it represents an unsupported member or namespace-qualified call
and matches nothing. `*` still matches any supported owner or name.
Use `type: "*"` for every ordered parameter, as in the
[EVP example](../testdata/cpp.json). Named or typed arguments require review
even when the spelling matches a declaration.

## Rule sets and release ranges

Each rule set carries a `versions` tag that names the library or platform its
rules detect and the releases they apply to:

```json
{
  "id": "x-crypto",
  "versions": {"library": "golang.org/x/crypto", "platform": false, "since": "v0.20.0", "until": null, "note": ""}
}
```

| Field | Meaning |
| --- | --- |
| `library` | Library or platform ID; a scope profile's `library` must name one of them |
| `platform` | Whether the ID is a platform, an API the runtime provides such as `jdk`, `go`, or `dotnet` |
| `since`, `until` | Half-open release range `[since, until)`; `null` leaves a side open |
| `note` | Free text |

An ID is either a library or a platform in every set that names it, and every
range must be ordered.

For `cpp` rules tagged `openssl`, a measured release such as `1.1.1w` is
later than `1.1.1`, so a rule set with `since: "1.1.1"` runs on both.
The [EVP example](profiles.md#openssl-release-boundaries) uses the detector's
numeric bounds to select rules on historical OpenSSL releases.

When measuring `library@version`, cribrate keeps a rule if its rule set
satisfies one of these conditions:

- The set is tagged with the measured library or platform, and the version is
  inside its range.
- The set belongs to another platform, since every program runs on its
  platform.

A rule of another library's set never runs. Selection starts from the roots and
follows only kept rules, so a rule reached only through dropped rules is
dropped too. The report's `ruleSelection` records the selected and dropped
counts per rule set.

## Compatibility

A changed document shape requires a new schema version. Unknown schema versions
fail validation. Manifests without `declaringRuleSet` on their rules, or with
rule sets that lack `versions` or `platform`, are rejected with an error that
asks for a re-export.
