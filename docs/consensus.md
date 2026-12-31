# MAGI Consensus Core (v1)

The first implementation is a deterministic, provider-neutral Python library for one finding and one assessment round. It does not invoke models, execute scans, authorise tool calls, or independently verify evidence.

## Inputs

- `CandidateFinding`: scoped candidate identity, asset, weakness, optional location.
- `ParticipantAssessment`: one independent result from each MAGI role, run ID, verdict or explicit execution failure, redacted rationale, evidence references, checks attempted, limitations and optional provider/model metadata.
- `EvidenceRecord`: a reference to a redacted artifact, candidate/scope/round identity, direction, source, method, timestamp, validation status, reproducibility, optional source version.
- `VerificationCoverage`: candidate/round-specific required checks with trusted outcomes. Empty coverage is not complete; denied or unavailable checks are not executed checks.

**Trust boundary:** the core accepts typed, trusted records from the application layer. A verifier must independently verify evidence and authorize/check coverage. The [fixed local benchmark](local-benchmark.md) implements a narrow verification boundary for built-in synthetic API-policy fixtures only; normal detector and hosted review inputs still cannot attest validation. No model-provided claim of `VALIDATED`, reproducibility or completed coverage may be used as authoritative input. A scanner match is an observation until separately validated. The core does not enforce session independence, redact raw input, inspect the provenance reference, or calculate severity. Do not supply raw secrets or sensitive artifacts.

## Decision precedence

The participant count is fixed at three, and quorum is fixed at two; missing, failed and abstaining participants do not lower it. Duplicate roles/run IDs, duplicate evidence IDs, unknown evidence references, and scope/candidate/round mismatches raise `ConsensusInputError`; never count such inputs as votes.

1. Validated supporting and refuting evidence together, validated refuting evidence against a positive majority, or validated supporting evidence against a negative majority: `INCONCLUSIVE`.
2. Positive majority and at least one validated, reproducible supporting record: `CONFIRMED`. A positive majority without that evidence: `POTENTIAL`.
3. Negative majority and explicit, non-empty, fully completed required checks, without contradictory evidence: `NOT_DETECTED`.
4. Required verification explicitly unavailable or not authorized, without sufficient positive evidence: `UNVERIFIED`.
5. Negative majority with incomplete or unspecified coverage, or insufficient consensus: `INCONCLUSIVE`.

A missing check does not invalidate already sufficient positive evidence but remains reported as a coverage limitation. Failed tasks, abstention, minority votes, evidence and coverage are preserved. Records are deterministically ordered by role and evidence ID. Policy version: `magi-consensus/1`.

## Example with synthetic data

```python
from magi_sec import (
    AssessmentState,
    CandidateFinding,
    ParticipantAssessment,
    ParticipantRole,
    Verdict,
    evaluate_consensus,
)

candidate = CandidateFinding(
    scope_id="local-demo",
    candidate_id="example-01",
    asset="synthetic-fixture",
    weakness="example-check",
)
round_id = "round-01"
votes = [
    ParticipantAssessment(
        scope_id=candidate.scope_id,
        candidate_id=candidate.candidate_id,
        round_id=round_id,
        role=role,
        run_id=f"test-{role.value}",
        state=AssessmentState.COMPLETED,
        verdict=verdict,
        rationale="Synthetic test opinion",
    )
    for role, verdict in zip(
        ParticipantRole,
        (Verdict.VULNERABLE, Verdict.VULNERABLE, Verdict.ABSTAIN),
    )
]

result = evaluate_consensus(candidate, round_id, votes)
print(result.status.value)      # POTENTIAL: two votes, but no validated evidence
print(result.votes.vulnerable)  # 2
```

For confirmed and non-detection examples, see the synthetic regression cases in [tests/test_consensus.py](../tests/test_consensus.py). The example is a library workflow, not a vulnerability scan or a deployed service.

## Development and CI

The default local test suite is dependency-free after package installation. Pull requests touching the Python source, tests, package configuration or CI workflow run one Python 3.12 job. Documentation-only changes do not consume a runner; an automatic duplicate run on main after merging is omitted. Superseded PR runs are canceled by concurrency. Use the CI workflow's manual dispatch to check Python 3.12 or 3.13 on demand (including a post-merge check if necessary). Validate both versions before release. Extend workflow path coverage when adding executable skills, fixtures, adapters or other runtime configuration.

These path filters assume no mandatory branch-protection check currently requires the workflow for documentation-only PRs. Revisit filters/check gates before enabling such a protection rule. An unavailable GitHub runner is not a passing test; local and remote results are reported separately.
