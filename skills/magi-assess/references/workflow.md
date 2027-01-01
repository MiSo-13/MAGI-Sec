# MAGI coordinator: bounded CLI workflow

This reference uses placeholders intentionally. Replace them only with
operator-authorized values. Do not copy synthetic IDs, scope, timestamps or
tool versions into a real assessment. All local artifacts should be kept in
a private operator-controlled directory outside the assessed tree.
The CLI has to be installed from a trusted MAGI-Sec package or checkout first. Do not install
anything without approval.

## 1. Start with existing detector inputs

For a reviewed multi-source plan that already references local authorized
scanner files:

```bash
magi-sec assessment-start --plan /approved/private/plan.json \
  --output-dir /approved/private/round-01 --mode light --client codex
```

For a single existing detector use `--tool` instead of `--plan`:

```bash
magi-sec assessment-start --tool semgrep \
  --assessment-id APPROVED_ASSESSMENT_ID --round-id UNIQUE_ROUND_ID \
  --input /approved/private/result.json --scope /approved/private/scope.json \
  --engine-version ACTUAL_VERSION --rules-version ACTUAL_RULE_REVISION \
  --observed-at ACTUAL_ISO8601_TIMESTAMP \
  --output-dir /approved/private/round-01 --mode light --client claude
```

The original preparation rules apply. Nuclei reads its event timestamps;
Gitleaks needs its scan mode, and configuration scanners require the
declared original source root. Source-review with an approved source snapshot
requires the snapshot and authorized current project root. Use
`assessment-start --help` for exact options. Never generate fictional
authorization or change the original scanner result. The input remains
unvalidated observations.

Prefer Light for a small initial workflow, Deep for larger authorized review,
or use an explicitly trusted profile path instead of the mode option:

```bash
magi-sec assessment-start --plan /approved/private/plan.json \
  --output-dir /approved/private/round-01 --profile /approved/private/profile.json
```

The starter creates a new sealed workspace and an offline preview with
`next_action`. It does not invoke scanners/models, install tools, or transfer
source. Exit 0 means preparation/preview completed without a warning,
not security. Exit 3 means warnings or a blocked selection; the prepared
bundle may still exist. Exit 2 means input or operational failure; inspect
the situation without overwriting the directory. Check the source states
and selected candidate inventory. If all candidates exceeded the budget,
reuse the existing directory and adjust `assessment-run --dry-run` rather
than create it again or truncate the selection. If no candidates were
observed, inspect detector coverage; do not report the target as safe.

## 2. No scanner report available

The `magi-discover` skill can propose structured candidate observations from
explicitly approved local source. Use a separate authorized discovery
session. For exact source bytes and locations, use `source-snapshot`
followed by `source-context` (manual ranges, approved graph/ast-grep
coordinates or a bounded operator-created Git patch). Inspect the
`source-discover-run --dry-run` summary and obtain separate exact-context
and provider approval before any live hosted discovery. Alternatively,
collect the discovery proposal in an explicitly approved manual session.
Do not automatically launch a scanner, install graph tools or expose the
entire project to a provider. Once the candidate JSON exists, prepare it
with `assessment-start --tool source-review` and its actual declared
scope/versions/observation metadata; use the matching snapshot if anchored.
A proposal is not a vote. Source-bound reviews still require exact
`source-context` or `source-review-plan` approval.

## 3. Review plan, consent, and independent participants

Re-preview the same prepared bundle and same requested mode, profile,
selection, client/model configuration, and budgets:

```bash
magi-sec assessment-run --run-dir /approved/private/round-01 \
  --mode light --client codex --dry-run
```

Inspect the exact candidate requests and scope before sharing. For mixed
client roles, inspect each provider. The option does not authorize transfer,
and a timeout is not a billing cap. The hosted adapter requires its own
supported environment and authorized authentication; do not read or send
credentials, or install or bypass isolation on failure.

Only after separate explicit approval, use the same options with
`--allow-provider-transfer` instead of `--dry-run` and save the JSON in
a new private file. If reviewing source slices, use the relevant
`--source-context`/location or `--source-review-plan` and the corresponding
exact `--approved-context` or `--approved-context-plan` value from
the matching source-bound preview. Optional `--approved-profile` checks
the selected custom profile fingerprint. Profile/mode alone
never implies permission.

If using manual review, each selected request lives under
`requests/<candidate_id>.json`. Send only that request and any separately
approved context to three fresh isolated sessions using `magi-review`.
Assign roles MAGI-01, MAGI-02, MAGI-03 and distinct run IDs. Never pass one
initial verdict to another role. Save schema-valid outputs privately at
`verdicts/<role>/<candidate_id>.json` in the prepared workspace. If a role
is unavailable, leave it unresolved; do not create a fabricated vote.
Use ABSTAIN when a participant genuinely judges the evidence insufficient.

## 4. Inventory progress and inspect results

```bash
magi-sec assessment-status --run-dir /approved/private/round-01
magi-sec assessment-collect --run-dir /approved/private/round-01
```

For a saved hosted report:

```bash
magi-sec assessment-status --run-dir /approved/private/round-01 \
  --report /approved/private/hosted-report.json
```

Status is offline and does not dispatch reviews. It verifies the prepared
inventory and matching report when provided; otherwise it examines the
manual workspace. It lists incomplete candidate IDs/role states, source
warnings, stop reason, and the next step. For hosted reports, inspect
`hosted_review` and candidate selection labels before deciding which incomplete
roles need attention. An old report is not a current checkpoint; use the
matching resume dry-run and its `checkpoint.recovery` attempt inventory.
Do not use manual status to
infer completeness of hosted reviews that exist only in a separate report.
Do not automatically redo completed reviews, overwrite outputs, or merge
votes from different reports. Retain separate reports for separate scopes
and rounds. Treat review status, coverage and source warnings separately
from the finding status and optional project policy decision.

## 5. Optional revision check and incremental selection

With the original scope/key and two source snapshots, run
`source-snapshot-compare --scope SCOPE --baseline OLD --current NEW`.
An explicit `--output` writes a private path inventory. Use the changed and
added-to-selection paths as hints only; never infer deletion from selection
removal or omit affected dependencies mechanically.

For an anchored saved source-review report with the original snapshot,
`assessment-revision-check --run-dir ROUND --report REPORT --source-id SOURCE
--snapshot SNAPSHOT --scope SCOPE --project-root ROOT --commit FULL_COMMIT`
checks selected bytes against an exact current local Git HEAD. This requires
explicit operator confirmation of a trusted local Git checkout and executable.
Inspect `revision_state` separately from `report_has_warnings`. A match is
not an attestation of the entire checkout or actual reviewer source access.
No previous votes are applied automatically; changes to selection or evidence
require a new independent evaluation. Do not install Git or launch scans
as part of these commands.

For approved incremental relationships, prepare a coordinate-only
`magi-source-relations/1` input from an operator-approved current index or
manually verified relationships. Use
`source-context --git-diff PATCH --relations HINTS --mode light` with the
same approved current snapshot, scope, root and fresh private output. The
hint document must contain the exact current snapshot HMAC, declared origin,
and only CALL/IMPORT/REFERENCE edges with exact relative path/line-range
endpoints. The existing relation selection is bounded and may omit related
ranges; inspect warnings rather than treating them as complete coverage.
Never execute/install tools automatically or use an index outside the
approved snapshot. Without relationship data use ordinary Git diff context.

For a batch of anchored source-review candidates from one approved snapshot,
an operator-prepared relationship file may also be supplied to
`source-review-plan --relations HINTS --mode light` together with the usual
scope, snapshot, proposals, selection and new private output options.
The v2 plan reserves every selected candidate's base three-role application
prompt before allocating residual prompt budget in sealed candidate order.
It records excluded relationships and may produce a valid plan with exit 3.
Inspect all candidate contexts and warning counts, and repeat the exact
`assessment-run --source-review-plan PLAN --dry-run` before separate provider
and exact plan-seal approval. If warnings occur, preserve them in the final
report and status inspection; do not silently reduce candidate selection or
interpret three completed roles as complete relationship coverage. No graph
execution or install is authorized by a plan.
