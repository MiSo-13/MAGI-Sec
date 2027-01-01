# Assessment history and retest comparison

A security team needs to follow a finding after a fix or a subsequent scan,
not just generate a new report. `assessment-compare` compares two existing
MAGI assessment JSON snapshots. It works for manual `assessment-collect`
and optional hosted `assessment-run` outputs. No scanner, AI provider, or
system under assessment is contacted during comparison. No workspace or
input report is modified and no prior votes are reused in a new round.

## 1. Prepare two rounds

For a real authorized workflow:

- Reuse the same private `MAGI_EVIDENCE_HMAC_KEY`, `assessment_id`, stable
  source IDs and exact approved scope files (including aliases and approval
  reference). Give each round a new `round_id`.
- Import freshly obtained authorized detector results, with actual declared
  observation times and engine/rule/catalog/DB versions. Do not reuse a stale
  result to suggest that a scan was executed again.
- Review the new round independently. Retain each final JSON aggregate from
  either `assessment-collect` or an explicitly authorized `assessment-run`.
  Use JSON output, not Markdown or a `--dry-run` execution plan. Keep both
  reports and the original workspaces in a private approved location.

The following **synthetic offline example** from the repository root has two
Semgrep results per round: one persistent, one previous-only and one
current-only. It uses handcrafted inputs, not actual scanner or AI results.
Use a disposable example key or the same persistent private key configured
for the real assessment workflow. Do not reuse a disposable key for a real
assessment. See [assessment setup](assessment-workflow.md).

```bash
umask 077
mkdir -p runs
export MAGI_EVIDENCE_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"

magi-sec assessment-prepare --plan examples/assessment-retest-baseline.json \
  --output-dir runs/retest-baseline
magi-sec assessment-prepare --plan examples/assessment-retest-current.json \
  --output-dir runs/retest-current

magi-sec assessment-collect --run-dir runs/retest-baseline > runs/baseline.json
magi-sec assessment-collect --run-dir runs/retest-current > runs/current.json

magi-sec assessment-compare --baseline runs/baseline.json \
  --current runs/current.json --format markdown
magi-sec assessment-compare --baseline runs/baseline.json \
  --current runs/current.json > runs/comparison.json
```

No reviewers are invoked in this example. Collection returns exit 3 because
verdicts are unavailable; the reports are still sealed and usable. The
comparison also returns 3 and shows one `NEWLY_OBSERVED`, one
`PERSISTING_CANDIDATE`, one `NOT_REOBSERVED`, zero verified remediations and
INCONCLUSIVE decision status for every observed candidate. With actual
independent reviews the previous/current verdict statuses are reported as
well; a review-status change never closes the finding automatically.

## 2. Understand the result

| Candidate history label | Meaning |
| --- | --- |
| NEWLY_OBSERVED | A candidate exists only in the current inventory with matching declared source context |
| PERSISTING_CANDIDATE | The same exact keyed candidate ID exists in both reports under the same source identity; scanner context changes may still be flagged |
| NOT_REOBSERVED | A previous candidate is absent from the current inventory with matching declared source context; remediation **not verified** |
| COMPARISON_UNAVAILABLE | Missing/failed/warning source, changed scope/tool/engine/rules/source selection, non-advancing scan time or changed source alias prevents a comparable inventory conclusion |

All rows preserve observed presence, the separate baseline/current source,
asset alias, weakness label, review status (when present), reviewer completeness,
and `decision_change`. The latter is compared only for the same persistent
candidate with matching declarations and all three roles completed in both
rounds. It is a change in judgment, not proof of risk reduction. Every row
is `remediation_status: NOT_VERIFIED`; an empty report does not establish
that a system is secure. Candidate identity includes the original detector's
location/version metadata; a changed line or package version may produce a
new ID. There is intentionally no heuristic correlation by CVE/CWE alone.

Sources are compared by matching source ID, exact scope digest (even a
formatting-only scope file change is treated conservatively), scope alias,
authorization reference, IaC original-root fingerprint, detector identity,
engine/rules version and source format. Engine/rule/DB updates are normal
across rounds; exact candidate IDs can still persist, but previous-only or
current-only candidates under changed declarations are comparison unavailable
rather than automatically new or cleared. A partially imported source,
including advisory warnings, also prevents an absence or new-detection
conclusion. `observation_order` is derived from declared times; Nuclei JSONL
has no scan-level time in the current report contract, so the comparison
marks `UNKNOWN` and warns even with matching declarations. Candidate history
is only relative to the supplied snapshots, not verified chronology.
Anchored source-review contexts also retain keyed snapshot and file-selection
fingerprints. Changed file bytes with identical selection are expected during
retests; the changed snapshot digest is reported rather than invalidating an
exact candidate identity. A changed file selection, including switching
between anchored and unanchored input, prevents comparable absence/new
claims (`SOURCE_SELECTION_CHANGED`). Neither digest attests execution or
remediation. See the [source snapshot workflow](source-snapshot.ko.md).
`same_input_bytes` warns when the original report input fingerprints match:
identical bytes might be a legitimate repeat or a replay, not proof that a
retest took place. `coverage` is always NOT_ATTESTED.

## 3. History integrity and limits

New `magi-assessment-report/1` JSON aggregates include `source_contexts` from
the original digest-verified normalized reports and a domain-separated
`report_hmac_sha256` over the entire canonical report (excluding the seal
field). Hosted execution metadata is included **after** the batch completes
in the report seal. Snapshots are read as bounded regular files (32 MiB
per report) with strict JSON duplicate-key rejection and validated inventory.
Comparison requires identical assessment IDs, distinct round IDs, the same
review policy version and HMAC key. The result carries the two report and
manifest seals and a separate comparison HMAC for local audit. HMAC is a
local integrity check, not a signature, legal authorization, publisher or
scanner authenticity attestation, immutable ledger, or proof of actual
independent model execution. A holder of the HMAC key can reseal data.

Legacy unsealed aggregate JSON is rejected. If you have an older intact
prepared directory, re-run `assessment-collect` with the same key and
original manual verdict files; it reads the earlier digest-bound detector
reports to create a new sealed aggregate. A previously saved unsealed
hosted aggregate cannot be retroactively authenticated from its prepared
directory because hosted runs did not persist their model responses. Do not
silently relabel a manual recollection as the old hosted result; keep the
legacy report for human reference or explicitly authorize a new hosted round.

Exit codes: 0 = comparison completed without report/source/order/replay
warnings (not a security pass); 3 = output available with incomplete reviews,
missing/changed/warning sources or unknown/non-advancing declared chronology,
repeated input, or unavailable comparisons; 2 = invalid input, wrong key,
unsealed/tampered report, incompatible assessment/policy/round or I/O error.
The comparison does not perform actual remediation verification, ticket
updates, provider calls or scan execution. There is no extra CI job.

For anchored AI source-review rounds, the local
[revision and snapshot comparison workflow](assessment-revision.ko.md)
adds distinct selected-byte and selection-set checks. It does not establish
the Git revision of other scanner reports, verify the whole checkout or
permit reuse of prior findings/votes as current evidence.
