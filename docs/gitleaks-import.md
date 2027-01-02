# Gitleaks secret-finding import

Gitleaks is an optional secret discovery detector alongside Nuclei, Semgrep,
Trivy and OSV advisory comparison. MAGI-Sec imports existing authorized
Gitleaks v8-style JSON arrays with **metadata only**. It does not execute
Gitleaks, read assessed files, test credentials against providers, rotate
credentials or launch an AI. A reported match does not establish an active
credential or confirmed exposure.

## Quickstart (synthetic data, offline)

Install MAGI-Sec as described in the [README](../README.md). For a disposable
synthetic test, generate a 32-byte key. For real assessments, obtain a persistent
key from an approved secret manager; never store it in the repository or report.

```bash
umask 077
export MAGI_EVIDENCE_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
mkdir -p runs

magi-sec scan-import --tool gitleaks --gitleaks-mode dir \
  --input examples/gitleaks-import/dir.json \
  --scope examples/gitleaks-import/scope.json \
  --engine-version 8.30.1 --rules-version synthetic-rules \
  --observed-at 2026-01-01T00:00:00Z \
  --requests-dir runs/gitleaks-round-1 --round-id round-1 \
  > runs/gitleaks-report.json
```

The example is hand-authored synthetic JSON, not actual scanner output or a
real credential. It yields one unvalidated candidate. Use a new directory for
each batch export. A selected candidate may instead be exported with
`--review-candidate CANDIDATE_ID --round-id round-1`. The exported request
uses the same [manual review](manual-review.md) and
[experimental client adapter](automated-review.md) contract as other detectors.

## Use with an authorized local scan

The following is an operator-managed example using the official
[Gitleaks CLI](https://github.com/gitleaks/gitleaks#usage). Install and verify a
trusted Gitleaks binary separately. Pin and record the engine and reviewed rule
catalog/configuration, use an approved repository and check whether history,
symlinks, archives, generated files, baselines, ignore rules and scan roots are
authorized. Do not scan arbitrary customer or third-party source. The importer
does not enforce scanner execution scope.

Run from the approved checkout root (this must match the scope manifest).
Store the raw report **outside the repository** in a private directory.
Even with the redaction flag, treat the original report and scanner logs as
sensitive; redaction is not a guarantee against disclosures in other fields.

```bash
umask 077
private_dir="$(mktemp -d)"
report="$private_dir/gitleaks.json"
gitleaks dir --redact=100 --report-format json --report-path "$report" \
  --timeout 120 --exit-code 10 .
scan_rc=$?
# 10 is the configured leak exit code, 0 means no reported leaks.
# If any other code occurs, stop and investigate the scan; do not import it as a clean result.
```

Use a reviewed pinned config (the engine's default catalog is tied to its
version; if you supply a custom config, record its revision). When approved
history rather than current files is in scope, explicitly use `gitleaks git`
and `--gitleaks-mode git` for the subsequent MAGI import. Git scan ranges and
coverage depend on the scanner invocation; an empty array does not prove that
all history was searched. Inspect scanner logs locally to establish whether the
expected files/commits were processed. Keep original files and logs under your
organization's retention policy; never upload raw reports to AI providers.

Use `magi-artifact-scope/1` with `kind: source` and explicit relative POSIX
path prefixes as in [scanner import](scanner-import.md). Use a separate scope
ID per approved checkout. Import with the real raw report path, engine
version, rule revision and observed timestamp. The JSON does not attest
its scan root, commit range, rules, actual execution success or completeness.

- `dir` accepts rows with a missing/empty Commit field.
- `git` requires a full 40- or 64-character hexadecimal commit ID per row.
  Historical matches remain separate from current-file matches and from each
  other. A match in history is not evidence that the current file contains it.
- File paths must be repository-relative paths under an approved prefix.
  POSIX is the default; explicit `path_style: windows-relative` also accepts
  safe Windows relative separators. See the [scope guide](scanner-import.md#1-configure-one-scope-per-scan).
  Do not strip an absolute path or rewrite untrusted paths to make a
  scope match. A reported non-empty SymlinkFile is excluded as unsupported.
  Absolute, traversal, drive-letter and noncanonical path forms are rejected.
  Import scope checks reported strings, not filesystem symlink resolution.
- stdin, SARIF, CSV, nested archive/synthetic path formats and missing or
  ambiguous location fields are outside the initial supported workflow.

## Privacy and review

Only a small set of public rule IDs is retained as literal labels
(generic-api-key, private-key, github-pat, github-fine-grained-pat,
aws-access-token and jwt). These labels describe reported detector rules, not
authenticated credential types or verified rule definitions. Other rule IDs
are represented by a scoped keyed pseudonym. File path, mode, commit and
coordinates contribute to a keyed location identity; raw paths and commit IDs
are not copied. Candidate identity includes location and rule, not any secret
or its hash. Repeated identical reported locations/rules are grouped; this is
not deduplication of a specific credential across files or revisions.

The importer parses the report in memory as untrusted JSON and never extracts
Secret, Match, Description, Fingerprint, Author, Email, Date, Message, Tags or
Entropy into output, diagnostics or review requests. In particular, it does
not forward scanner-provided severity or infer CVEs/CWEs from the raw result.
The report records unknown severity and UNVALIDATED evidence.

Gitleaks extends the existing common report with `source_hmac_sha256` and
sets `source_sha256` to null rather than publishing a plain digest of a
potentially guessable credential-bearing report. This is HMAC-SHA-256 of
the UTF-8/ascii domain prefix `gitleaks-report/1`, a NUL separator, scope ID,
a NUL separator and the exact raw report bytes, using the dedicated
`MAGI_EVIDENCE_HMAC_KEY`. Reimporting the exact same report with the same scope
ID/key yields the same digest; redacted and unredacted versions of the report
may yield different digests but the same candidate identities. Existing
Nuclei, Semgrep and Trivy report shapes and digests are unchanged.
Use the keyed digest, original private report and row index to reproduce the
observation. Do not publish the key or reuse a service authentication key.

Safe metadata still includes operator-declared scope/asset labels and versions,
reported line/column coordinates, report byte count and known public rule
labels. Choose non-sensitive operator values and review exports before
sharing; this is data minimization, not a universal anonymizer. In particular
the parser cannot protect against a malicious operator intentionally encoding
secrets in trusted labels. It does not validate scanner provenance or credential
validity. No key or report is sent externally by the import command.

Reviewers should seek approved local evidence of the owner, affected system,
credential type, actual exposure, rotation/revocation status and relevant
audit logs, without reproducing or using the credential. For suspected actual
exposure, follow the organization's private incident-response process and
coordinate rotation/revocation with the responsible owner. Removing a secret
from current source alone does not establish remediation of Git history or
existing exposure. Two positive AI votes over this observation remain
POTENTIAL, not CONFIRMED.

## Exit codes and limits

- 0: imported report, potentially containing candidates; not a clean verdict.
- 2: invalid input, scope, options, resource limits or I/O failure; no partial
  report emitted (a failed batch I/O can leave a partial new directory).
- 3: report emitted with excluded or malformed rows; inspect counts and
  diagnostics. There is no negative vote from an empty or incomplete report.

32 MiB JSON input, 100,000 rows, 10,000 unique candidates, five source pointers
per candidate and 50 diagnostic samples; duplicate JSON keys, malformed
top-level JSON and resource limit violations fail closed. An empty JSON array
is accepted with coverage NOT_ATTESTED. Null is not a valid report.

## Optional real-scanner acceptance (not part of CI)

The included harmless marker fixtures and standalone
`examples/gitleaks-import/fixtures/rules.toml` are for an optional local check
with an installed trusted Gitleaks version, **not a production ruleset**.
For each of the positive and negative fixture directories, run the approved
directory scan from inside that directory with this config (absolute config
path outside the fixture), using distinct private output files and the flags
above. Import each report with the example scope (use separate scope IDs if
retaining both as distinct assessed roots), actual engine version, the
synthetic config revision and `--gitleaks-mode dir`.

Expected positive: one candidate with an opaque rule ID and no marker in
output/request. Expected negative: zero candidates, coverage NOT_ATTESTED.
Check observed scanner exit codes, raw report format and scanner success
locally. Record observed results separately; this is a proposed manual gate,
not an executed real scanner test. Git-history mode has synthetic regression
coverage and still needs real-history acceptance.

Official report reference: [Gitleaks JSON format example](https://github.com/gitleaks/gitleaks/blob/master/testdata/expected/report/json_simple.json).
