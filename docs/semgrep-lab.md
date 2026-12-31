# Semgrep CE real-scanner acceptance lab (magi-semgrep-fixtures/1)

This optional Linux command runs an actual Semgrep Community Edition CLI against
a fixed, public, synthetic source corpus. It verifies a real scanner's results
and creates a normal [sealed MAGI assessment](assessment-workflow.md), ready for
independent Codex/Claude reviews. It is not an arbitrary repository scanner,
a general detection benchmark, a secret validator or a production-security
attestation. The existing `scan-import` remains the path for authorized
external scanner reports.

## Install and run

Install MAGI-Sec normally. Separately install the tested Semgrep version in a
trusted virtual environment, without signing into Semgrep or adding API keys:

```bash
python -m pip install .
python -m venv .venv-semgrep
.venv-semgrep/bin/python -m pip install 'semgrep==1.190.0'

umask 077
export MAGI_EVIDENCE_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
mkdir -p runs

magi-sec scanner-lab --tool semgrep \
  --semgrep-bin .venv-semgrep/bin/semgrep \
  --round-id round-01 --output-dir runs/semgrep-lab \
  > runs/semgrep-lab-result.json
```

If Semgrep is already available on PATH, omit `--semgrep-bin`. This lab
currently pins exactly 1.190.0: missing/unsupported CLI, malformed
version output, failed execution, diagnostics, unexpected inventory and
failed import are not treated as a passing scan. It never installs a tool
or downloads a rule during a lab run. Install the CLI from a trusted
source; the version check is compatibility validation, not proof of binary
authenticity.

## What the lab checks

The rules are original fixed local syntax patterns; no remote rule catalog
is fetched. Each has a matching example and a nonmatching counterpart:

| Language | Reviewed pattern | Counterpart |
| --- | --- | --- |
| Python | subprocess invocation with explicit shell=True | argument-list invocation with shell=False |
| Python | explicit unsafe YAML loader | safe_load |
| Java | MD5 digest selection (security context must be reviewed) | SHA-256 digest selection |

The snippets are only parsed; none of the code is imported, compiled or
executed. These are scoped rule expectations, not actual exploitation,
security proofs for the negative snippets or CVEs. Semgrep must report
all six paths as scanned, the exact three expected matches, no extra or
duplicate match, no scan errors or reported skipped rule/path, and the
pinned engine version. Absence of a match without a scanned-file record
is insufficient.

The worker creates a private temporary directory with the six files, the
fixed JSON rule config and fresh home/cache/tmp locations. It runs the
trusted CLI with explicit file arguments, local rule config, metrics and
version checks disabled, OSS-only and strict mode, a single job, rule
timeout, file-size cap and an overall 30-second scan timeout. The version
probe has its own 10-second bound; both use the shared 256 KiB combined
stdout/stderr cap. The process does not inherit the caller's environment
or login configuration. There is no supplied target, repository, arbitrary
rule or scanner flag. No external destinations or source transfers are
requested. This is **not** an OS-enforced network/mount sandbox; trust the
installed scanner and run this only with the synthetic fixtures. Scanning
untrusted or real repository files with this launcher is deliberately
unsupported. In the development environment the active network namespace
probe was denied; the [Nuclei constrained HTTP launcher](nuclei-lab.md) is implemented with a fail-closed preflight, but its real HTTP acceptance gate remains open.

## Inspect results and use MAGI

A successful run emits a `magi-scanner-lab-report/1` JSON receipt with the
engine version, exact rule SHA-256, each fixed fixture's source digest,
expected/observed match and the sealed assessment manifest. The receipt
reports the test corpus only; the embedded ordinary assessment manifest
uses the existing integrity contract. The raw scanner response remains in
the temporary workspace, discarded after preparation. No raw source,
scanner prose, paths or credentials are copied to generated review requests.

The actual scan produces three unvalidated candidates (nine expected role
results) through the existing Semgrep import adapter. Modern CE results
include `validation_state: NO_VALIDATOR` alongside `engine_kind: OSS`;
MAGI accepts that combination only for explicit security-category results.
Other validation states and non-Code categories remain excluded; this
field never grants validated MAGI evidence.

```bash
magi-sec assessment-collect --run-dir runs/semgrep-lab --format markdown

magi-sec assessment-run --run-dir runs/semgrep-lab --all-candidates \
  --client codex --auditor claude --max-sessions 9 --dry-run
```

With no verdicts, collection returns exit 3: three INCONCLUSIVE candidates
and nine UNAVAILABLE roles, not confirmed findings. The hosted preview
plans nine sessions without executing provider commands. Use the
[manual review skill](manual-review.md) or the [hosted batch workflow](batch-review.md)
with its explicit data-transfer consent and prerequisites. Actual inference
is not part of this lab.

The normal assessment report still has `coverage: NOT_ATTESTED` and
`provenance_verified: false`. A successful lab verifies local fixture pattern
detection and report integration, not proof of exposure, real-world recall,
model accuracy or independent session isolation.

For authorized business repositories, run approved Semgrep rules in the
organization's separately controlled source-analysis environment, record
engine/rule versions, and use the [existing scanner import](scanner-import.md)
with an explicit source scope. Automatic real-project scanning is not enabled
by this command.

## Regression tests

Default CI does not install Semgrep or execute the real integration test.
With the trusted pinned executable available, explicitly enable the test:

```bash
MAGI_TEST_SEMGREP_BIN="$PWD/.venv-semgrep/bin/semgrep" \
  python -m unittest discover -s tests -v
```

The default suite checks fixed arguments, private environment, version and
output failures, missing negative coverage, duplicate/unexpected matches,
normalization and sealed assessment handoff with synthetic responses.
The opt-in test runs the real executable, imports its output, collects
the resulting assessment and previews the nine reviewer sessions.

Exit codes: 0 = expected fixture inventory and clean bundle, 2 = invalid
input/missing executable/unsupported version/scan or normalization failure,
3 = prepared bundle with assessment warnings, 130 = cancellation. Existing
output directories are rejected; a broken fixture or scanner preflight
does not create a bundle. Interrupted filesystem writes may leave a partial
directory and no valid seal.

References: [Semgrep CE scan configuration](https://docs.semgrep.dev/customize-semgrep-ce),
[metrics control](https://docs.semgrep.dev/metrics),
[JSON fields](https://docs.semgrep.dev/semgrep-appsec-platform/json-and-sarif).
