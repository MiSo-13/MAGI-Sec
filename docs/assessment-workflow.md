# Integrated offline assessment workflow

One assessment plan combines existing authorized detector files, optional
OSV comparison, independent review requests and an aggregate consensus report.
This is the first integrated **offline** orchestration stage: there is no
scanner/process execution, provider call, automatic source transfer, verified
session isolation or trusted active-check/evidence boundary in these commands.
The existing independent-review skill and single-candidate client adapter
remain available separately. For opt-in hosted batch review of the same bundle,
see [assessment-run](batch-review.md).

## Combined start and progress inspection

`assessment-start` accepts the same plan/single-report input as
`assessment-prepare` plus selection, Light/Deep or trusted profile, budgets,
and client preferences. It defaults to Light and returns the prepared
inventory summary with the same offline preview as `assessment-run --dry-run`.
No provider or scanner is started. A blocked selection (exit 3) may leave a
valid prepared workspace; adjust the preview on that existing directory.

`assessment-status --run-dir PATH` inspects manual verdict files;
add `--report PATH` to inspect a verified matching sealed report instead.
These are separate sources of progress, not auto-merged votes. It reports
incomplete roles, source states and any hosted stop reason; it does not
automatically resume a review or prove coverage. See the
[coordinator guide](assessment-coordinator.ko.md).

## 1. Prepare one assessment

Install MAGI-Sec from a trusted checkout. Run the included synthetic plan
from the repository root. All six detector inputs and the optional OSV
snapshot are handcrafted examples, not real scanner or model outputs.
Use an installation-specific 32-byte HMAC key (64 hex characters) from an
approved secret manager for real work. Retain the same key through preparation
and collection. This disposable key is only suitable for the example:

```bash
umask 077
export MAGI_EVIDENCE_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
mkdir -p runs

magi-sec assessment-prepare \
  --plan examples/assessment-plan.json \
  --output-dir runs/synthetic-assessment
```

Expected: six imported detector sources, eight candidate requests, two Trivy
candidates enriched with unvalidated OSV comparisons, and 24 expected
participant results. The example uses fixed historical timestamps for
reproducibility. For real work, set the actual scan/retrieval/evaluation times.

The command writes a new private workspace (never overwrites an existing
directory) and prints its manifest to stdout:

```text
runs/synthetic-assessment/
  manifest.json
  sources/                  # redacted detector inventories, by source ID
  advisories/               # optional OSV comparison, by source ID
  requests/                 # one JSON request per candidate ID
  verdicts/
    MAGI-01/                # independent Analyzer verdict files
    MAGI-02/                # independent Verifier verdict files
    MAGI-03/                # independent Auditor verdict files
```

Only the prepared redacted reports/requests are copied into the workspace.
The raw input reports and plan are not copied. Inspect the manifest's source
states, counts, authorization/coverage limitations and advisory states. A
failed source does not prevent independent remaining sources from being
prepared, and an unavailable/invalid optional advisory preserves the original
Trivy candidates without OSV observations. A failed import does not generate
a negative finding. A single failed or warning source yields exit 3 and
remains explicitly recorded. Use the appropriate single-detector command
with the same authorized files to troubleshoot source errors locally.

### Prepare a single report without a plan file

For an existing authorized report, supply the same source metadata directly.
This example uses the included synthetic Semgrep files and the sample key
and private parent directory setup above. Use a fresh output directory:

```bash
magi-sec assessment-prepare --tool semgrep \
  --assessment-id synthetic-code-review --round-id round-1 \
  --input examples/scanner-import/semgrep.json \
  --scope examples/scanner-import/semgrep-scope.json \
  --engine-version 1.100.0 --rules-version synthetic-rules \
  --observed-at 2026-01-01T00:00:00Z \
  --output-dir runs/synthetic-code-review
```

The source ID defaults to the selected tool name; use `--source-id` to
choose a stable explicit ID. Set `--max-candidates` to override the same
default of 256. Relative paths refer to the current directory, unlike
relative paths in a plan file. Detector-specific flags follow the table
below (`--observed-at`, `--gitleaks-mode`, `--source-root`). The command
constructs canonical plan JSON in memory, verifies it using the same
parser and seals its bytes without saving a separate plan. It imports
existing reports only; no scope is inferred or authorization issued.
Use the same source ID and scope for later retests. All six scanner
types and `source-review` AI proposals are supported; multi-source and optional OSV advisory enrichment
still require `--plan`. Do not mix direct source options with `--plan`.
See the [project review quickstart (Korean)](project-quickstart.ko.md)
for a practical workflow using already obtained authorized reports.

### Plan format

The [example plan](../examples/assessment-plan.json) includes all six scanner adapters. AI proposals can also be imported with the [source-review workflow](source-discovery.ko.md).
Use strict JSON with no unknown keys, no duplicate keys, a unique safe
assessment ID and a unique review round ID:

```json
{
  "schema_version": "magi-assessment-plan/1",
  "assessment_id": "backend-review",
  "round_id": "round-01",
  "max_candidates": 256,
  "sources": [
    {
      "source_id": "source",
      "tool": "semgrep",
      "input": "/approved/reports/semgrep.json",
      "scope": "/approved/scopes/source.json",
      "engine_version": "1.100.0",
      "rules_version": "approved-rules-revision",
      "observed_at": "2026-01-01T00:00:00Z"
    }
  ]
}
```

Every source requires a distinct source ID, tool, input, scope, engine version
and rules/catalog revision. IDs and version labels are limited to non-sensitive
letters, digits, dots, underscores and hyphens (64 characters, first character
alphanumeric). New source IDs must also be portable filenames (no Windows device names such as CON or NUL). Source selection is explicit, not discovered automatically.
File paths are interpreted relative to the plan file's directory or may be
explicit absolute paths. Parent traversal (`..`), implicit globs, environment
expansion and symlink/special input files are not accepted. Use trusted private
directories and operator-created plans. The source scope itself retains all
existing adapter-specific approval and boundary semantics; the plan does
not broaden any source scope.

| Tool | Additional fields |
| --- | --- |
| nuclei | None (event timestamps from JSONL) |
| semgrep | observed_at |
| source-review | observed_at; optional source_snapshot and snapshot_root together ([source snapshot guide](source-snapshot.ko.md)) |
| trivy | observed_at; optional advisory object |
| gitleaks | observed_at; gitleaks_mode=dir or git |
| trivy-config, checkov | observed_at; source_root (original approved absolute POSIX scan root) |

The optional Trivy advisory object has `input`, `retrieved_at`,
`evaluated_at` and optional `max_age_days` (1–365, default 7). See
[advisory comparison](advisory-check.md).
For source-review, the optional paired snapshot inventory and project root reverify selected current source bytes and candidate positions. The same pair is available in direct mode as `--source-snapshot` and `--snapshot-root`; if verification fails, that source fails instead of falling back to unanchored import. The root and snapshot paths follow plan-relative resolution, except an explicit root of "." is permitted.

Other supported options and limitations remain as in the
[multi-detector guide](scanner-import.md), [secret import](gitleaks-import.md)
and [IaC import](iac-import.md).

Candidate identity and authorization remain **per original source scope**;
the assessment is a container, not a grant of extra access. Different tools
are not deduplicated merely by CVE, CWE or resource label. If identical
candidate IDs recur across sources, preparation fails before producing a
bundle, rather than silently overwriting observations or voting twice. Keep
one report per existing candidate identity; use distinct scope IDs only for
genuinely distinct authorized scopes, not to evade deduplication.

### Preparation integrity

The manifest contains SHA-256 digests of each prepared report, advisory and
request, a keyed digest of raw plan bytes, and a domain-separated
HMAC-SHA-256 seal of canonical manifest JSON excluding the seal field.
Canonical JSON is ASCII/ensure_ascii, sorted keys, compact separators,
and no NaN. Digests bind local bytes; the seal detects modifications by
parties without the key. This is not a signature, attestation of scanner
origin, proof of authorization, or tamper resistance against the key holder.
The consensus policy version is recorded; a changed policy requires preparing
a new bundle. All prepared data is produced before writing; the manifest is
published last. An I/O failure can leave an incomplete new directory;
do not reuse it, inspect/remove it and choose a fresh destination.

## 2. Review candidates independently

Use the existing shared [MAGI skill](manual-review.md) from Codex or Claude
Code (or another compatible independent reviewer). Give each participant
only their assigned request, authorized minimized local evidence, role and
unique run ID. Each role returns one JSON verdict in the existing versioned
contract. Do not provide the other roles' verdicts, give access to their
workspaces, or instruct a model to run a whole aggregate review in one
session. Explicitly approve any data transfer or hosted model use. Review
and redact free text before saving. The prepare/collect CLI does not launch
models, attest isolation or spend provider usage.

The operator collects the three sealed initial verdicts in the corresponding
role directories after the sessions finish. The **file name is the exact
candidate ID plus .json**, matching the prepared request:

```text
verdicts/MAGI-01/CANDIDATE_ID.json
verdicts/MAGI-02/CANDIDATE_ID.json
verdicts/MAGI-03/CANDIDATE_ID.json
```

All files use the existing [verdict contract](../skills/magi-review/references/verdict.md).
The existing `review` command can still inspect a single candidate locally.
The experimental `run` command produces a single-candidate decision report,
not a raw verdict file; do not put that report into a verdict directory.
Alternatively, [assessment-run](batch-review.md) reviews selected candidates
through the experimental isolated CLI adapter with explicit transfer approval
and bounded session budgets. It produces a separate aggregate report and does
not read or overwrite these manual verdict files.

## 3. Collect and report

Run with the same HMAC key used at preparation, after saving the local verdict
files. The command does not alter the workspace. Save reports outside the
sealed artifacts with private permissions:

```bash
magi-sec assessment-collect --run-dir runs/synthetic-assessment > runs/assessment-report.json
magi-sec assessment-collect --run-dir runs/synthetic-assessment --format markdown > runs/assessment-report.md
```

Before processing any participant results, collection checks the manifest
seal and all referenced prepared files (reports, advisory comparisons and
review requests) and their bound candidate/scope/round IDs. Missing or altered
prepared files, wrong keys or incompatible policy versions fail closed. A
separate unlisted file does not add a candidate or vote. The bundle directories
must remain private and intact; symlink leaf inputs or symlink bundle child
directories are rejected. Concurrent hostile filesystem writers are outside
this local workspace trust boundary.

Collection uses the unchanged consensus engine. Missing verdict files are
UNAVAILABLE; invalid JSON, oversized data, wrong role/identity or duplicate run
IDs are INVALID; unreadable files are FAILED. Roles are not inferred from
untrusted JSON. The same actor can still simulate multiple outputs; this
manual workflow cannot establish independence. Missing and failed roles never
lower the two-of-three quorum.

The aggregate JSON includes per-source (and advisory) states/counts,
per-candidate status/reason/vote counts, role states and verdict directions,
observation IDs and keyed run/response digests. It does **not** include
untrusted free-text rationales, claimed model/provider names, raw run IDs or
checks attempted; retain approved redacted original verdict files privately
if detailed reasoning is needed. The Markdown report is a concise summary
with counts and the same candidate IDs. Metadata and original scanner
inventories may still be sensitive; inspect before sharing.

Without actual validated reproducible support, a positive majority is
POTENTIAL; negative votes without trusted completed scope coverage are
INCONCLUSIVE. In the bundled example with **no** submitted verdicts, expect
eight INCONCLUSIVE candidates and 24 UNAVAILABLE participant results, not a
clean assessment or failed scanner. The default offline collector cannot
produce CONFIRMED or verified NOT_DETECTED from these unvalidated inputs.
No candidate, or all complete abstentions, does not imply safety.

### 4. Compare retest rounds

Save JSON results from manual collection or authorized hosted runs. Current
aggregate reports seal their final contents and include minimized context from
the digest-bound detector reports. `assessment-compare` verifies both snapshots
and compares exact candidate identities across distinct rounds. See the
[retest guide and offline example](assessment-retest.md) for source compatibility,
status interpretation, integrity and legacy-report limitations. No disappearance
is automatically a verified fix.

### 5. Export SARIF for local integration

`assessment-sarif --report runs/assessment-report.json --output runs/assessment-report.sarif`
verifies the sealed aggregate with the same key. It creates a private SARIF
2.1.0 document with review-only results; location disclosure is disabled by
default. An explicit matching sealed source review plan is needed for
relative file/line locations. No upload, new review or source execution
occurs. See the [SARIF guide (Korean)](assessment-sarif.ko.md) for exit codes
and consumer limitations.

### Limits, status and exit codes

- Plan: 64 KiB; 1–16 sources; candidate limit 256 by default, configurable
  1–1000. A candidate budget violation or ambiguous duplicate candidate ID
  fails preparation without truncating the candidate set.
- Original source/scope/advisory reads: 128 MiB aggregate (per-adapter existing
  bounds also apply). Prepared output: 64 MiB aggregate, 16 MiB per
  report/advisory, request/response 64 KiB, manifest 2 MiB. Verdict reads:
  128 MiB aggregate, including oversized read attempts up to the per-file
  limit plus one byte. No automatic provider calls or active scans. AI proposal input is independently limited to 64 KiB and 256 rows.
- Exit 0: prepared/imported without warnings OR aggregate report produced
  without incomplete source/participant states. This is **not** a pass/fail
  security verdict; even INCONCLUSIVE findings may yield 0.
- Exit 2: invalid plan/command, failed artifact integrity, exhausted
  assessment-wide budget or workspace I/O error. No summary is emitted.
- Exit 3: prepared/aggregate report produced with a failed/warning source,
  stale/failed/partial advisory or missing/invalid/failed participant result.
  Inspect the output instead of treating it as a successful security test.

Prepare and collect remain deterministic and offline. The opt-in hosted batch
adapter is experimental. Actual selected scanner execution, real client
compatibility, trusted validation and a measured normal/vulnerable fixture
corpus are still release gates.
