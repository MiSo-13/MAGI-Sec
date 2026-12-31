# Local security-policy benchmark (magi-local-api/1)

The fixed corpus is a first executable evidence-verification and evaluation
boundary. It is **not** a live scanner, an HTTP service, a framework penetration
test, a production proof of security, or a measured AI accuracy result.

It exercises protected application operations through fixed in-process
Python test doubles with synthetic account, tenant and record identifiers.
No network listener, HTTP client, subprocess, external dependency, arbitrary
target, credential/token, source filesystem, or provider call is involved.
All inputs and operations are defined by the installed corpus and cannot be
extended by a JSON review request. Spring Boot/Django framework integration
and real scanner/AI acceptance tests remain future work.

## Corpus and oracle

The public corpus has 12 cases: one deliberately deficient implementation and
one policy-satisfying counterpart per control.

| Control | Required policy | Cases |
| --- | --- | ---: |
| Authenticated principal | Protected summary requires an authenticated principal | 2 |
| Active account | Inactive accounts cannot access the protected summary | 2 |
| Object ownership | Private report requires its owning account in the correct tenant | 2 |
| Tenant boundary | Tenant-shared report is readable only within the owning tenant | 2 |
| Administrator role | Administrative summary requires administrator privilege | 2 |
| Download cache policy | Designated private download includes Cache-Control no-store | 2 |

These are scoped policy labels, not CVEs or exhaustive tests of security.
In particular no-store is a fixture-specific data-handling requirement;
a missing directive is not a universal vulnerability claim. Authentication
is represented by trusted in-process principal context, not actual JWT or
password validation. File download is represented by a synthetic response
marker and headers, not real files or deployed HTTP/cache behavior.

Each case runs two fresh in-process probe sequences. The verifier observes
an authorized baseline and the policy boundary; a successful baseline with
a repeatable violation supports the candidate, and a successful baseline
with repeatable policy satisfaction refutes it. Failed baselines, unexpected
responses, exceptions or inconsistent observations cannot grant coverage.
The independently declared expected label is compared with the observed
direction, not used to manufacture the direction.

Only this built-in fixture scope can mint validated evidence and completed
coverage. The benchmark does not trust request fields, scanner reports,
model output, stored labels or a user-selected external program as evidence
of verification. The same local code executes twice, which is reproducibility
for this small fixture, not independent replication or provider attestation.

## Prepare requests (offline)

Install from a trusted checkout, then use the same HMAC key across preparation
and evaluation. Retain a private output directory. This generated ephemeral
key is suitable for the synthetic example:

```bash
umask 077
export MAGI_EVIDENCE_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
mkdir -p runs

magi-sec benchmark-prepare --output-dir runs/local-benchmark --round-id round-01
```

The command runs all 12 fixed cases twice. If a fixture disagrees with its
declared label or is not reproducible, preparation fails without writing a
bundle. Otherwise the new private workspace contains:

```text
runs/local-benchmark/
  manifest.json
  requests/api-01.json ... api-12.json
  verdicts/MAGI-01/
  verdicts/MAGI-02/
  verdicts/MAGI-03/
```

The manifest binds the corpus version, policy version, round and request bytes
with an HMAC seal and SHA-256 request digests. The key holder can reseal data;
this is not a trusted external signature. The workspace must remain private
with a trusted local filesystem. Existing directories and symlink leaf
directories/files are rejected; hostile concurrent filesystem modification is
outside this trust boundary.

Each request uses the existing MAGI review contract with a policy description
and minimized observed behavior (authorized baseline plus boundary outcome).
It contains neither the expected label nor any attestation of validation or
coverage. The code/corpus and expected labels are public and observations are
deliberately simple; do not treat this as a hidden holdout or use it to claim
general model precision/recall.

## Review independently, then evaluate

Use the existing [shared manual review skill](manual-review.md) in separate
Codex or Claude Code sessions for each candidate. Provide only the assigned
request, role and fresh run ID. Do not share other reviewers' results or the
label registry. Review and redact before saving one existing-contract verdict
per role in the corresponding directory (for example
`verdicts/MAGI-01/api-01.json`). The evaluator itself never calls a provider.
The existing `assessment-run` command targets detector assessment bundles,
not this benchmark bundle; automatic benchmark reviewer invocation is a
separate future integration.

Run with the original key:

```bash
magi-sec benchmark-evaluate --run-dir runs/local-benchmark > runs/benchmark.json
magi-sec benchmark-evaluate --run-dir runs/local-benchmark --format markdown > runs/benchmark.md
```

Before any fixture rerun, evaluation checks the complete manifest seal, request
inventory, request content hashes, corpus/policy versions and candidate/round
identities. It then reexecutes each fixture and compares its regenerated
request with the prepared bytes. A broken oracle, changed behavior or
mismatched label is excluded from both metrics and cannot mint trusted evidence
or completed coverage. This prevents an untrusted model or editable report
from upgrading a regular assessment. The same consensus policy is applied
with the newly generated fixture-only evidence/coverage, after collecting
independent votes. Evidence direction opposed to a majority blocks final
confirmation or non-detection. A fixture result alone is never a model vote.

Reports include role states, vote counts, per-case expected and observed
outcome, runtime coverage/validation, contradiction reasons, fixture version,
and keyed run/response digests. Raw model prose and claimed provider metadata
are omitted. The output reports only fixture-specific coverage;
production coverage and session independence remain NOT_ATTESTED/not_attested.
The benchmark workspace is not modified by evaluation.

## Metrics

The result reports two matrices over **oracle-valid cases only**:

- Initial majority: at least two VULNERABLE = positive, at least two
  NOT_DETECTED = negative; otherwise unresolved.
- Evidence-aware consensus: CONFIRMED = positive, NOT_DETECTED = negative;
  POTENTIAL, INCONCLUSIVE and UNVERIFIED = unresolved.

The expected label defines the positive/negative classes. TP/FP/TN/FN
count only explicit positive or negative decisions. Unresolved positives
and unresolved negatives are counted separately so abstention/failure
cannot be mistaken for a correct non-detection.

| Metric | Definition |
| --- | --- |
| Precision | TP / (TP + FP) |
| Recall | TP / all oracle-valid positive cases (including unresolved positives) |
| False positive rate | FP / all oracle-valid negative cases (including unresolved negatives) |
| Decision coverage | (TP + FP + TN + FN) / all oracle-valid cases |
| Resolved accuracy | (TP + TN) / resolved cases |

A zero denominator produces JSON null (Markdown —), not a fabricated score.
Coverage must be read alongside accuracy/precision. Participant failure,
invalidity and abstention are reported separately. Do not interpret a
measurement without knowing the fixture count and the review input source.

## Local evaluation status and exit codes

The default corpus has six policy violations and six policy-satisfying controls.
In deterministic local regression tests the observed directions matched all
12 labels. Synthetic reviewer tests check correct-majority and deliberately
wrong-majority paths (including the evidence-conflict override) and are
**tests of the evaluator**, never measurements of an actual model. With no
submitted verdicts, the actual CLI produces 12 valid fixture oracles,
36 UNAVAILABLE roles, 12 INCONCLUSIVE decisions and zero decision coverage.
No precision or resolved accuracy can be calculated in this mode.

- 0: successful preparation, or evaluation with complete role responses and
  valid oracles; not a security pass or a required metric threshold.
- 2: invalid inputs, key/seal/request integrity failure, existing output
  directory, or preparation oracle failure.
- 3: evaluation report with missing/failed/invalid reviews or invalid oracles.
  Inspect the partial report.

Default CI remains the existing single Python test job. Actual framework
fixtures, real detectors, authorized hosted reviewer runs and blinded,
larger diverse evaluation corpora are required before production claims.
