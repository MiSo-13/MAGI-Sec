# MAGI participant contract (version 1)

The maintainer supplies a shared JSON review request with schema_version
`magi-review-request/1`, scope_id, candidate_id, round_id, asset, weakness,
optional location, and optional observations. Each observation has evidence_id,
source, method, reference and observed_at (an ISO 8601 timestamp with zone).
Observations are unvalidated. Use only their IDs; do not generate new IDs.

Return exactly these fields (example values are synthetic):

```json
{
  "schema_version": "magi-participant-verdict/1",
  "scope_id": "synthetic-demo",
  "candidate_id": "demo-001",
  "round_id": "round-1",
  "role": "MAGI-01",
  "run_id": "analyzer-session-1",
  "verdict": "VULNERABLE",
  "rationale": "The synthetic route appears to permit access without an ownership check.",
  "evidence_ids": ["source-note"],
  "checks_attempted": ["read-only source review"],
  "limitations": ["No active verification performed"]
}
```

Copy scope_id, candidate_id and round_id exactly; copy the assigned role and run_id.
The other valid roles are MAGI-02 and MAGI-03. The other valid verdicts are
NOT_DETECTED and ABSTAIN. All fields above are required. The only optional fields
are provider and model_version (actual values, if known). Arrays may be empty;
their strings must be unique. Each string is nonblank, at most 1024 characters
and contains no control characters; arrays have at most 32 entries. The whole
UTF-8 JSON file is at most 64 KiB. Do not use duplicate object keys.

Do not add state, evidence validation, coverage, severity or CVE fields. The
collector records execution failures separately; model output cannot attest
trusted evidence or required checks.
