# Local security-policy benchmark (magi-local-api/1)

The fixed corpus is a first executable evidence-verification and evaluation
boundary. It is **not** a live scanner, an HTTP service, a framework penetration
test, a production proof of security, or a measured AI accuracy result.

It exercises protected application operations through fixed in-process
Python test doubles with synthetic account, tenant and record identifiers.
The fixture verifier and the prepare/manual-evaluate commands use no network
listener, HTTP client, subprocess, external dependency, arbitrary target,
credential/token, source filesystem or provider call. The optional
`benchmark-run` connects only these verified requests to the existing
isolated hosted reviewer after explicit transfer consent. All local fixture
operations are defined by the installed corpus and cannot be extended by a
JSON review request. This is the default `--corpus local`. The optional
[Django/DRF corpus](django-benchmark.md) uses real framework components with
a distinct scope and runtime-bound manifest. The optional [Spring API corpus](spring-benchmark.md)
uses real MockMvc and Spring Security with a source and dependency-lock-bound
manifest. Actual hosted AI and broader scanner acceptance remain separate gates.

To evaluate the earlier **source candidate discovery** stage, rather than
verdicts on an existing candidate, use the separate
[fixed source-discovery benchmark](source-benchmark.ko.md). Its static labels
and offline proposal scores never grant validated runtime evidence.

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
not this benchmark bundle; use `benchmark-run` below for optional hosted
review instead of collecting manual files.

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

## Optional hosted reviewer integration

Use the same prepared bundle and HMAC key. The experimental Linux
[automated-review prerequisites](automated-review.md) apply: trusted native
CLI binaries, Bubblewrap, and API-based provider authentication. The existing
subscription login store is not reused. Actual hosted compatibility is still
unverified; no provider call is needed for the default offline workflow.

First preview the full corpus without constructing a provider client:

```bash
magi-sec benchmark-run --run-dir runs/local-benchmark \
  --all-candidates --client codex --auditor claude \
  --max-sessions 36 --max-seconds 600 --dry-run
```

Preview verifies the HMAC seal, all prepared requests, and all 12 fresh local
fixture oracles; it then prints the exact selection, manifest seal, roles,
requested models, limits and expected session count. It reads no provider
credentials or login store, and transfers nothing. The live command repeats
the same fail-closed preflight. A changed or broken fixture, changed request
or invalid budget aborts the entire hosted pass before any client is
constructed, even if the affected candidate was not selected. A resealed
arbitrary prompt cannot be transmitted: each request must exactly match
the current installed fixture's regenerated JSON.

After inspecting the synthetic requests, confirming the provider's data
processing rules and accepting possible API charges, explicitly opt in:

```bash
umask 077
magi-sec benchmark-run --run-dir runs/local-benchmark \
  --all-candidates --client codex --auditor claude \
  --max-sessions 36 --max-seconds 600 --timeout 120 \
  --allow-provider-transfer > runs/hosted-benchmark.json
```

- Choose `--client codex` or `--client claude` for a single provider, or
  override individual roles with `--analyzer`, `--verifier`, `--auditor`.
  The model/binary options are the same as for `assessment-run`. Only selected
  providers are constructed.
- The default full-corpus session budget is 36 (3 per case), configurable
  from 3–300. To run fewer cases, replace `--all-candidates` with repeatable
  `--candidate EXACT_ID` arguments from the manifest. The count of selected
  cases times three must fit the limit before launching any CLI.
- The shared batch deadline defaults to 600 seconds (1–3600); per inference
  session timeout defaults to 120 seconds (1–300). Capability probes and
  inference subprocesses are clipped to the remaining shared deadline.
  Offline preflight and final rendering are outside this budget. There
  are no automatic retries. The limit is client sessions/time, not API
  request count, token use or monetary spend.
- The runner sends only the canonical synthetic review request, assigned
  role and fresh run ID, with tools disabled in the existing fresh namespace.
  The expected label, validated oracle records and peer judgments are not
  passed to the model. The hosted process shares the host network; this
  is not an OS destination allowlist. No active checks against external
  targets are authorized.
- The automatic pass ignores and does not overwrite existing manual verdict
  files. The report is written to stdout; no raw provider response is
  retained. Run IDs remain keyed digests; response digests are null in
  hosted mode (there are no retained raw verdict files). No checkpoint
  resume or automatic retry is provided.
- `--format markdown` emits a Markdown report for that invocation instead
  of JSON. Running the live command twice dispatches a second set of
  sessions and may incur additional charges. Preview always emits JSON.

The same application-layer batch runner is used for detector assessments
and benchmark evaluation. The latter accepts only the intact fixed corpus
and applies independently reexecuted fixture evidence *after* each candidate's
initial typed participant judgments have returned. The fixture evidence
does not create any votes. The same validated initial assessments are reused
for the evidence-aware decision, without trusting model-supplied coverage
or passing validated evidence into the model request.

Authentication failures, unavailable/unsupported clients, malformed
verdicts, timeouts and cancellations are reported instead of voting.
A failure of one role does not stop other roles unless the common deadline
or cancellation requires it. A handled session interruption stops dispatch
and emits a partial report; interruption outside the coordinator, process
termination or output I/O failure may leave no report. Unselected cases are
visible as UNAVAILABLE with unresolved predictions. Both JSON and Markdown
record hosted selection, client/session state and dispatch counts; JSON
also records requested models, probed client versions and fixed diagnostics.
Requested model/version is not attestation of the model actually served,
and a dispatched session does not necessarily indicate a successful provider
call. The workspace remains unchanged.

## Metrics

The result reports two aggregate matrices and three individual-role matrices over
**all oracle-valid cases**, including unselected cases as unresolved:

- Initial majority: at least two VULNERABLE = positive, at least two
  NOT_DETECTED = negative; otherwise unresolved.
- Evidence-aware consensus: CONFIRMED = positive, NOT_DETECTED = negative;
  POTENTIAL, INCONCLUSIVE and UNVERIFIED = unresolved.
- Individual roles: VULNERABLE = positive, NOT_DETECTED = negative;
  ABSTAIN, missing or unsuccessful = unresolved. Role scores help inspect
  disagreements but mix the role prompt and configured provider/model;
  they are not a controlled general comparison of model quality.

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
The installed hosted CLI smoke test also previews 36 sessions and reports
all 36 as UNAVAILABLE, with 12 INCONCLUSIVE decisions, when both executable
paths are deliberately nonexistent. The development environment's offline
doctor reported `sandbox_or_version_probe_failed` for Codex and
`native_client_unavailable` for Claude Code. No hosted inference or actual
model accuracy was established; the real-client gate remains required.

- 0: successful preparation, valid hosted preview, or evaluation with
  complete role responses and valid oracles; not a security pass or a
  required metric threshold.
- 2: invalid inputs, key/seal/request integrity failure, missing transfer
  consent, invalid selection/budget, existing output directory, or required
  oracle failure.
- 3: evaluation report with missing/failed/invalid/unselected reviews,
  invalid offline oracles or exhausted hosted deadline. Inspect the
  partial report.
- 130: cancelled hosted execution; partial report if handled during review.

Default CI remains the existing single Python test job, with synthetic hosted
client responses only. Optional real Django/DRF integration tests run when
the extra is installed; the real Spring integration runs only when the locked
Java libraries are explicitly selected. Additional framework fixtures, real detectors,
authorized hosted reviewer runs and larger diverse, blinded evaluation
corpora are required before production claims.
