# Conforma Policies

Rego policies for validating container image attestations, pipeline definitions, and Tekton tasks.
Evaluated by the [Conforma CLI](https://github.com/conforma/cli) using OPA. Bundled as OCI artifacts.

## Build & Test

```bash
make test                    # Run all tests (verbose, 100% coverage enforced)
make TEST="pattern" test     # Run tests matching regex
make coverage                # Show uncovered lines
make fmt                     # Format rego (run before every commit)
make lint                    # Regal linter + license headers
make ci                      # Full CI: quiet-test + acceptance + opa-check + conventions-check + fmt-check + lint + regal-test + generate-docs + check-go-directive
make generate-docs           # Regenerate Antora docs from annotations (commit changed files)
```

Single test via the CLI: `ec opa test ./policy -r <test_name>`

## Single-File Verification

```bash
regal lint path/to/file.rego         # Lint a single Rego file (fast)
opa check --strict path/to/file.rego  # Parse/type-check a single Rego file (matches CI strict mode)
```

## Key Conventions

- **100% test coverage is enforced.** Every `.rego` file needs a `_test.rego` file. CI fails otherwise.
- **Run `make fmt` before committing.** CI checks formatting.
- **Run `make generate-docs` after changing policy annotations.** Commit the regenerated files.
- **Developer prerequisites:** `jq` is required for the Claude Code PostToolUse hook (auto-formats `.rego` files on edit).
- All tools (ec, opa, conftest, regal) run via `go run` with versions pinned in go.mod — no local installs needed.
- **Go directive lockstep:** All `go.mod` files in the repo (root, `acceptance/`, `docs/`) must declare the same `go` directive. CI enforces this via `make check-go-directive`. When bumping the Go version, update all `go.mod` files together.
- Tests run network-isolated when `unshare` is available.
- **Test attestation mock patterns:** Tests for `test_attestation` require Sigstore/OCI mock
  infrastructure (referrer descriptors, SLSA provenance builders, verify mocks). See
  `policy/release/test_attestation/test_attestation_test.rego` and
  `policy/lib/intoto/trust_test.rego` for the canonical mock patterns.

## Policy Annotations

Every policy rule requires METADATA annotations. Missing or malformed annotations fail `make conventions-check`.

**Name checks for the desired success condition.** When adding a new `deny` or `warn` policy check,
its METADATA `title` and `custom.short_name` must describe the desired success condition, not the
violation that triggers the rule. For example, use `title: No foo blockers` and
`short_name: no_foo_blockers`, not `title: Foo blockers found` and `short_name: foo_blockers_found`.
The `failure_msg` should describe the violation.

```rego
# METADATA
# title: Short rule name
# description: What the rule validates
# custom:
#   short_name: machine_readable_identifier
#   failure_msg: User-facing error message with %s interpolation
```

## Architecture (design rationale and non-obvious parts)

**Collections** (`policy/*/collection/`) group related rules. Collection files are minimal package
declarations (e.g., `package collection.minimal`) — they do not import policy packages. Rules declare
their own collection membership via a `collections:` list in their METADATA `custom:` annotations
(see `policy/release/attestation_type/attestation_type.rego` for the pattern). Examples: `minimal`
(basic validation), `slsa3` (SLSA Level 3), `redhat` (Red Hat-specific).

**SLSA dual-format:** The library in `policy/lib/tekton/` normalizes both SLSA v0.2 and v1.0
attestation formats. Policies consume the normalized form — don't branch on SLSA version in rules.

**Rule data** lives in `example/data/` (required tasks, trusted task bundles, known RPM repos).
These files have `effective_on` dates — rules with future dates are warnings, not failures.

**Design docs** in `design/` capture non-obvious design rationale, cross-repo knowledge, and
architectural constraints that aren't derivable from the code. Check there before reverse-engineering
a subsystem.

**Dual test-result validation:** Test results are validated through two parallel paths that must
maintain feature parity:
- `policy/release/test/` validates pipeline task results (`TEST_OUTPUT` from SLSA provenance).
- `policy/release/test_attestation/` validates in-toto test-result attestations verified through
  Sigstore/SLSA provenance chains (via `policy/lib/intoto/trust.rego`).

When adding or modifying test result rules (e.g. a new result status, changed failure semantics),
both packages must be updated together.

**Trust verification chain:** `policy/lib/intoto/trust.rego` couples `lib.intoto`, `lib.sigstore`,
`lib.tekton`, and OCI builtins to verify that in-toto statements were produced by trusted pipelines.
The trust model is fail-closed: if blob fetching, JSON parsing, or type validation fails for a
referrer, that statement is silently excluded from `verified_statements` (no error is emitted).
Consumer deny rules in packages like `test_attestation` surface the absence as a policy violation.

**Test attestation input contract:** Konflux test-result attestations (evaluated by
`policy/release/test_attestation/test_attestation.rego`) always include
`predicate.configuration[0].name` (the test name) and `predicate.timestamp` (RFC 3339 with
nanosecond precision). The `test_attestation` package relies on these fields for deduplication:
attestations are grouped by name and only the latest timestamp per group is evaluated. Attestations
without a valid (non-empty string) `timestamp` are excluded from evaluation by design — this is
intentional deduplication behavior, not a fail-open path. Missing-timestamp or missing-name edge
cases in this package are low-severity theoretical concerns, not high-severity vulnerabilities,
because the Konflux attestation producers guarantee these fields.

## Input Contract (`input.image`)

Policies access the image under evaluation via `input.image`. The canonical reference for its shape is the acceptance sample at `acceptance/samples/policy-input-golden-container.json`, generated by `ec validate image --output policy-input`.

**Available fields:**

- **`input.image.config`:** OCI image config (`.Labels`, `.Env`, `.Cmd`, `.WorkingDir`)
- **`input.image.files`:** Map of in-image file paths to their parsed content — only populated for operator bundle images, absent from the golden-container sample
- **`input.image.parent`:** Parent image metadata (`.ref`, `.config`)
- **`input.image.ref`:** Fully-qualified image reference including digest (e.g., `registry/repo@sha256:...`)
- **`input.image.signatures`:** Cosign signature envelopes attached to the image
- **`input.image.source`:** Source SCM metadata (`.git.url`, `.git.revision`)

**Image digest access pattern:** To obtain the image digest, use the `image.parse` helper from `policy/lib/image/`:

```rego
import data.lib.image

ref := image.parse(input.image.ref)   # returns {digest, repo, tag}
ref.digest                             # "sha256:..."
```

Do **not** access `input.image.digest` directly — this field is not part of the established input contract. The existing usage in `policy/release/lib/attestations.rego` (`_statement_subject_matches_image`) is a known exception pending migration to `image.parse`. Tests that mock `input.image.digest` conceal this gap because OPA allows `with` to bind any path regardless of whether the field exists at runtime.

## Rego Evaluation Model (for AI reviewers)

Rego is a declarative policy language (Datalog-inspired), not imperative code:
- Multiple rule bodies with the same name are **disjunctions** (OR). Conditions within a body are
  **conjunctions** (AND).
- Rules can define partial sets (`deny contains ...`), complete values (`allowed := true`), or
  functions (`f(x) := y`). `default` and `else` provide declarative fallback selection — not
  imperative control flow.
- Focused tests of individual clauses are preferred. Integration tests through higher-level rules
  (e.g., testing `deny`/`warn` output) are appropriate when composition affects behavior — bindings,
  aggregation, fallback selection, or final violation output.
- Prefer `some x in collection` over explicit iteration, `object.get(obj, key, default)` over
  key-existence checks, and `x in {a, b}` over chained equality.
- **Undefined propagation:** When a rule body references a field that does not exist or has an
  unexpected type, the reference evaluates to undefined, which causes the entire body to produce no
  result. This is not an error — it is silent. Policy rules that do not guard against unexpected
  input types can be bypassed by malformed input.
- Do NOT suggest imperative patterns that Rego does not provide: early returns, try/catch, or
  exception handling. These concepts do not exist in Rego.

## Product and Tool Name Conventions

Use the canonical casing for product and tool names in documentation, code comments, and policy
annotations. Incorrect casing is a review finding.

| Name | Correct | Incorrect examples | Reference |
|------|---------|-------------------|-----------|
| roxctl | `roxctl` | Roxctl, ROXCTL | [Red Hat ACS docs](https://docs.redhat.com/en/documentation/red_hat_advanced_cluster_security_for_kubernetes/4.0/html-single/roxctl_cli/index) |
| cosign | `cosign` | Cosign, COSIGN | [Sigstore project](https://docs.sigstore.dev/) |
| Sigstore | `Sigstore` | sigstore, SIGSTORE | [Sigstore project](https://www.sigstore.dev/) |
| Rekor | `Rekor` | rekor, REKOR | [Sigstore project](https://docs.sigstore.dev/logging/overview/) |
| Fulcio | `Fulcio` | fulcio, FULCIO | [Sigstore project](https://docs.sigstore.dev/certificate_authority/overview/) |
| Tekton | `Tekton` | tekton, TEKTON | [Tekton project](https://tekton.dev/) |
| SLSA | `SLSA` | slsa, Slsa | [SLSA spec](https://slsa.dev/) |
| Conforma | `Conforma` | conforma (when referring to the product) | Project convention |
| Clair | `Clair` | clair, CLAIR | [Clair project](https://quay.github.io/clair/) |
| OPA | `OPA` | opa (when referring to the product) | [Open Policy Agent](https://www.openpolicyagent.org/) |
| Rego | `Rego` | rego (when referring to the language) | [OPA docs](https://www.openpolicyagent.org/docs/latest/policy-language/) |

**Notes:**
- CLI tool names used as commands (e.g., `opa check`, `cosign verify`) naturally appear in
  lowercase — that is correct. The table above applies when referring to the tool or project
  by name in prose.
- Package paths, variable names, and Rego identifiers follow their own naming conventions and
  are not subject to these rules (e.g., `data.lib.sigstore` is a valid package path).

## Common Change Patterns

- **Add a release policy rule:** follow the pattern in `policy/release/attestation_type/attestation_type.rego` (rule + `_test.rego` in a subdirectory, declare `collections:` in METADATA)
- **Add a pipeline policy rule:** follow the pattern in `policy/pipeline/required_tasks.rego`
- **Add a shared library function:** see `policy/lib/tekton/` for reference implementation. Must have direct unit tests in the corresponding `_test.rego` file — indirect coverage through callers is not sufficient
- **Fetch and parse an OCI blob:** use `oci.parsed_blob(ref)` from `data.lib.oci`, not `json.unmarshal(ec.oci.blob(ref))` directly. A Regal lint rule (`prefer-parsed-blob`) enforces this
- **Add a new collection:** `policy/*/collection/<name>/` — a minimal package declaration (no imports needed). No new tests needed for the collection itself; the CLI repo tests collection filtering and `make conventions-check` validates dependency-collection superset constraints. If new rules are added alongside the collection, those rules need `_test.rego` coverage as usual
- **Add/modify test result validation:** update both `policy/release/test/` (pipeline task results) AND `policy/release/test_attestation/` (in-toto attestations). These packages must maintain feature parity
- **Modify attestation trust verification:** `policy/lib/intoto/trust.rego` couples `lib.intoto`, `lib.sigstore`, `lib.tekton`, and OCI builtins. Fail-closed: if any step fails, the statement is excluded (no error emitted). Consumer deny rules in packages like `test_attestation` surface the absence as a policy violation

## Review Checklist for New Policy Rules

- **`effective_on` date required:** New deny/warn rules MUST include an `effective_on` date in their
  METADATA annotation (under `custom:`) to provide a migration window before enforcement begins.
  Rules without `effective_on` enforce immediately on deployment, which can break existing builds
  without warning. Look for the annotation block above each new `deny contains` or `warn contains`
  rule and verify it includes `effective_on: <future RFC 3339 date>`. See existing rules in
  `policy/release/` for the pattern. Rule data entries in `example/data/` YAML files (e.g.,
  `required_tasks.yml`, `trusted_tekton_tasks.yml`) also use `effective_on` for data-driven rules.
  **Exception:** Rules that are both opt-in (require explicit user configuration to activate) and
  fail-closed (produce no output when unconfigured) may omit `effective_on`, since unconfigured
  builds are unaffected. When omitting `effective_on` for this reason, document the rationale in the
  PR description.
- **Collection membership:** New rules must declare membership in the appropriate collection(s) via
  the `collections:` key in their METADATA annotation. See existing rules in `policy/release/` for
  the pattern.
- **Test coverage:** Every new rule needs tests in a corresponding `_test.rego` file. CI enforces
  100% coverage.
- **Direct unit tests for new helper functions:** New public helper functions in `policy/lib/` must
  have direct unit tests in the corresponding `_test.rego` file — not just indirect coverage through
  consuming rules. 100% coverage through indirect tests alone is not sufficient for functions with
  multiple logical branches. Direct tests should exercise each logical branch, edge cases (empty
  strings, non-string values, boundary conditions), and the function's contract independent of any
  specific caller.
- **Undefined-propagation completeness:** For each input field referenced in a new deny/warn rule
  body, verify what happens when that field is (a) entirely missing from the input, (b) present but
  a different type than expected (e.g., array instead of object, scalar instead of array), or (c)
  has unexpected internal structure (e.g., list entries that are not objects, objects missing
  required keys). In Rego, accessing a missing or wrong-typed field causes the clause to evaluate
  to undefined, making the entire rule body produce no result — effectively turning a policy check
  into a silent pass. Use guards like `is_object(x)`, `is_array(x)`, or `is_string(x)` before
  accessing fields, or add dedicated validation clauses that fire on malformed input. See PR #1871
  for examples of this pattern in `policy/lib/tekton/task.rego` (`malformed_params`),
  `policy/task/trusted_artifacts/trusted_artifacts.rego` (`_malformed_workspaces`), and
  `policy/pipeline/basic/basic.rego` (`input_format`).

## Security Documentation Maintenance

When a PR modifies trust-boundary code — specifically files in `policy/lib/tekton/` that handle trusted task rules, data input paths, or merge/validation logic — check whether `THREAT_MODEL.md` describes the affected architecture. If it does, update the relevant sections in the same PR. Key sections to check:

- **Section 3.3:** trusted task data flow and merge architecture
- **Threats DP-2 and LE-4:** injection and precedence threats
- **Security-critical rule data keys table:** ensure new or removed keys are reflected
- **Open questions and recommendations:** update or close entries referencing the changed components

## Rego Evaluation Model (for AI reviewers)

Rego is a declarative policy language (Datalog-inspired), not imperative code.
Understanding its evaluation model is critical for accurate code review.

### Evaluation Semantics

- Multiple rule bodies with the same name are **disjunctions** (OR). Conditions
  within a body are **conjunctions** (AND).
- Rules evaluate to `true` or `undefined` — there are no "return values" or
  control flow. Do not describe Rego rules as "returning" values or having a
  "public API" in the imperative sense.
- There is no call/return mechanism, no early returns, and no try/catch.

### Testing Idioms

- Testing each conjunction term independently is **sufficient and idiomatic**.
  Because rules compose declaratively (AND/OR), full coverage of individual
  clauses provides equivalent assurance to testing the composed rule.
- Do not request integration tests through higher-level rules (e.g.,
  `is_registry_dependency`) when individual clause tests exist and `make test`
  enforces 100% coverage.
- This repo enforces 100% test coverage via `make test`. If coverage is met,
  the tests are sufficient.

### Idiomatic Patterns to Suggest

When reviewing Rego code, prefer these idiomatic patterns over verbose alternatives:

| Instead of | Suggest |
|------------|---------|
| Explicit iteration / index-based loops | `some x in collection` |
| Manual key-existence checks | `object.get(obj, key, default)` |
| Chained equality (`x == "a"; x == "b"`) | `x in {"a", "b"}` |
| Verbose negation | `not rule_name` |

### What NOT to Suggest

- **Early returns or control flow** — Rego has none.
- **Try/catch or error handling** — Rego has no exceptions.
- **Null guards for parser-guaranteed keys** — if the input schema guarantees a
  key exists (e.g., from `ec.oci.blob` or SLSA attestation structure), do not
  suggest defensive key-existence checks.
- **Integration tests through higher-level rules** — when individual clause tests
  exist and coverage is 100%, this adds no value and reflects imperative testing
  assumptions.

## PR Conventions

Conventional commits are encouraged. Run `make ci` before pushing. CI runs on every PR via
`.github/workflows/pre-merge-ci.yaml`. Policy bundles are published on merge to main via
`.github/workflows/push-bundles.yaml`.

## Retro filing

When running as the `retro` agent, invoke the `retro-filing-policy` skill
before writing output. It is loaded by the derived retro harness and is the
enforcement layer; this pointer is only reinforcement. Scores 0–3 are
summary-only, while scores 4–5 remain subject to the upstream duplicate and
recently-closed checks before filing.

