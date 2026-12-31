# Infrastructure-as-code evidence import

Two optional offline adapters supplement the existing SAST, SCA, DAST and
secret-discovery detectors. They normalize failed configuration checks into
the common MAGI review contract; these are not confirmed vulnerabilities,
deployed-state observations, or extra votes.

| Command selector | Supported initial input |
| --- | --- |
| trivy-config | Trivy schema-2 filesystem misconfiguration JSON, Class=config, Type=dockerfile, kubernetes, terraform, cloudformation, azure-arm or ansible |
| checkov | Checkov source JSON, a single report or array of up to 128 framework reports, check_type=dockerfile, kubernetes, terraform, cloudformation, arm, bicep or ansible |

Only the indicated report shapes are interpreted. Unsupported frameworks,
rendered Helm/plan formats, external modules/caller locations, Trivy
multi-occurrence metadata and other scanner families are excluded and counted
where present. Docker Compose has no dedicated importer in this stage.
Cloud accounts, container image config, live Kubernetes clusters, SARIF,
Checkov full-report (checks instead of results) and Windows path formats
are not supported. Real executable acceptance remains pending.

## Offline quickstart

The example inputs are hand-authored **synthetic records**, not real scanner
results or claims about the named rules. Install MAGI-Sec as in the README.
Use a persistent, installation-specific 32-byte HMAC key from an approved
secret manager for real work; the following disposable key is for this
synthetic example only:

```bash
umask 077
export MAGI_EVIDENCE_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
mkdir -p runs

magi-sec scan-import --tool trivy-config \
  --input examples/iac-import/trivy.json \
  --scope examples/iac-import/scope.json --source-root /synthetic/project \
  --engine-version 0.69.0 --rules-version synthetic-config \
  --observed-at 2026-01-01T00:00:00Z \
  --requests-dir runs/trivy-config-round-1 --round-id round-1 \
  > runs/trivy-config-report.json

magi-sec scan-import --tool checkov \
  --input examples/iac-import/checkov.json \
  --scope examples/iac-import/scope.json --source-root /synthetic/project \
  --engine-version 3.2.1 --rules-version synthetic-config \
  --observed-at 2026-01-01T00:00:00Z \
  --requests-dir runs/checkov-round-1 --round-id round-1 \
  > runs/checkov-report.json
```

Each example yields one unvalidated candidate and one review request. Use a
new directory per export, or choose one candidate with
`--review-candidate CANDIDATE_ID --round-id round-1`. The same
[manual review](manual-review.md) and [experimental independent clients](automated-review.md)
consume these requests. The separate `--tool trivy` SCA importer and
`advisory-check` retain their existing artifact scope and behavior.

## Use with an authorized source scan

Obtain a trusted, pinned scanner separately. Keep raw reports and logs in an
access-controlled directory outside the approved checkout. They may contain
secrets, account information, resource names, code snippets or personal data.
Neither adapter launches the scanner, evaluates cloud credentials or resolves
files. Record the real scanner version, approved rules/catalog revision,
scan time, root and scope. Check the invocation status locally before
importing; no report or tool failure is a safety result.

For Trivy use an approved config-only directory scan with JSON output (see the
[Trivy config command](https://trivy.dev/docs/latest/references/configuration/cli/trivy_config/)).
The input must declare ArtifactType=filesystem and ArtifactName equal to
`.` or the exact approved absolute root. Reported targets may be safe relative
POSIX paths or canonical absolute paths under that root. Mixed vulnerability,
secret, license and other unsupported findings are counted but never promoted
to IaC candidates. Use a separate SCA input when needed.

For Checkov use an approved source directory scan with JSON output and
explicit supported frameworks (see
[CLI options](https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html)).
Use local reviewed rules, no platform API key or unapproved remote module/rule
downloads, and the normal or quiet JSON format. Do not use --full-report,
which changes the result envelope. Actual scanner execution (including any
rule catalog retrieval) is outside this adapter and must follow your
organization's execution/network approval policy.

The `--source-root` option is a **declaration** of the original absolute POSIX
scan root, not a local filesystem path to read. It must be canonical and
non-root: no traversal components, doubled separators, trailing separator,
drive letters or relative syntax. Use a non-sensitive unique scope ID per
approved repository and safe relative path prefixes in the
[magi-artifact-scope/1 source manifest](scanner-import.md).

Checkov's `file_path` can represent a slash-prefixed root-relative display
path. MAGI does **not** remove a leading slash without corroborating it:
`file_abs_path` must be canonical and located under the declared source root,
and `file_path` must agree with the derived relative path (or that exact
absolute path). A separate `repo_file_path` is not used as proof. Unrelated
display/absolute paths are rejected. Scope matching is lexical, so these
checks do not establish actual filesystem reads, symlink resolution or scan
provenance. A Trivy report declaring `.` does not establish where it ran.

## Counts and evidence semantics

- Trivy: only `Status: FAIL` rows are candidates; PASS is a reported success,
  EXCEPTION a reported exclusion. Optional MisconfSummary counts are used
  even when non-failures are omitted from the detail array. A discrepancy
  with failure detail or more detailed passes/exceptions than the summary
  declares yields a warning.
- Checkov: only failed_checks with check_result.result=FAILED are candidates.
  Summary counts must be nonnegative integers. Quiet JSON may omit passed,
  skipped and parsing-error arrays while retaining their summary counts.
  If provided arrays disagree with the summary, record a warning and retain
  the larger count. An error, skip or unsupported framework is not a negative
  result. Scanner-reported version discrepancies are warnings.
- `reported_passes` and `reported_failures` are scanner-declared counts of
  interpreted groups (including rows later excluded by MAGI scope or
  validation). They do not count distinctly validated assets or candidates.
  `scanner_skipped`, `scanner_errors`, `unsupported`, `out_of_scope`,
  `malformed`, `duplicates`, and `unique_candidates` describe ingestion
  and limitations. Checkov parsing error text is not retained.
- Candidate identities are scoped to detector, relative path, framework,
  keyed resource identity, reported lines and rule identity. Different
  resources, frameworks or detectors remain separate. Missing line ranges
  are allowed only if a resource is present; columns are unknown (null),
  not fabricated. A moved resource or changed rule can change identity.
- An empty report never certifies complete coverage; Trivy's omitted/null
  Results is additionally warned as incomplete. No pass or skip becomes a
  MAGI NOT_DETECTED verdict; all candidates remain UNVERIFIED with
  UNVALIDATED observations.

## Privacy

No raw code, source path/root, resource identifiers, configuration values,
messages, guidance, links, policy names or rule snippets are copied. AVD and
CKV public-ID-shaped labels are retained for rule lookup (these shapes do not
authenticate a rule); other IDs are scoped keyed pseudonyms. Framework labels
are restricted to known source frameworks. Only numeric-shaped scanner version
metadata is retained. Severity is a constrained scanner label or unknown,
not a final risk score.

Like Gitleaks, IaC reports set `source_sha256` to null and expose
`source_hmac_sha256` instead. HMAC-SHA-256 is computed using the dedicated
key over the ASCII domain prefix `trivy-config-report/1` or `checkov-report/1`,
NUL, ASCII scope ID, NUL, exact raw bytes. A separate scoped
`source_root_hmac_sha256` identifies the declared root. Common candidates
include the new optional `config_framework` field. Existing detectors'
serialized report shapes and source digests are unchanged.

Private metadata remains (operator-provided aliases/versions, timestamps,
line numbers, report size, public-ID-shaped labels). Use non-sensitive
operator metadata and review exported requests before any hosted transfer.
The importer minimizes disclosure; it does not prove origin, authenticate
rules or provide universal anonymization. Use original private files and
record pointers for authorized human verification without forwarding raw
configuration. Never use this output to justify an uncontrolled config
change; verify the deployed environment and remediation in scope.

## Limits and exit codes

32 MiB each input, 100,000 combined raw result records and interpreted
reported check counts, 10,000 distinct candidates, 128 Checkov framework
reports, bounded diagnostic and source pointer samples. Duplicate JSON keys,
invalid top-level format, invalid root/scope or exceeded resource budgets
fail closed; malformed individual groups or rows cause warnings.

- 0: report produced without warnings, possibly with candidates.
- 2: invalid input/scope/option, resource budget or export error.
- 3: report produced with exclusions, discrepancies or incomplete input.
  Inspect all counters and diagnostics.

## Optional real-scanner acceptance (not in CI)

The two fixture roots under `examples/iac-import/fixtures` contain static
Dockerfiles with a root user versus an explicit non-root user. Do not build
or execute them. From each directory, run separately authorized config-only
Trivy and Checkov dockerfile scans using local trusted pinned rules and
private outputs. Import the results with the corresponding actual root and
a separate scope ID for each retained assessment. The expected contrast is
the root-user control; other policy results may differ with the catalog.
Confirm the rule semantics and scanner invocation, inspect the actual
positive/negative record shapes, and record observed results before claiming
real compatibility. Synthetic tests do not establish actual scanner
behavior; neither scanner executable was available in the development
environment for this adapter.

Upstream structure references: [Trivy report](https://github.com/aquasecurity/trivy/blob/main/pkg/types/report.go),
[Trivy misconfiguration fields](https://github.com/aquasecurity/trivy/blob/main/pkg/types/misconfiguration.go),
[Checkov record](https://github.com/bridgecrewio/checkov/blob/main/checkov/common/output/record.py)
and [Checkov JSON report](https://github.com/bridgecrewio/checkov/blob/main/checkov/common/output/report.py).
