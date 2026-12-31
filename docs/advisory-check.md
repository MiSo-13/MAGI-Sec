# Offline OSV advisory applicability

`advisory-check` compares **existing Trivy vulnerability candidates** with
locally supplied Open Source Vulnerabilities (OSV) records. It does not
discover all installed dependencies, fetch advisories, scan a network, execute
code, prove exploitability, or discover zero-days. It does not replace vendor
advisories, deployment configuration review, or independent validation.

## Quickstart (synthetic, no network)

From an installed MAGI-Sec checkout, use an installation-specific 32-byte
HMAC key (64 hexadecimal characters). Retain it securely for stable candidate
identities; do not commit it or include it in reports.

```bash
export MAGI_EVIDENCE_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"

magi-sec advisory-check \
  --input examples/advisory-check/trivy.json \
  --scope examples/advisory-check/scope.json \
  --advisories examples/advisory-check/osv.json \
  --engine-version 0.69.0 --rules-version synthetic-db \
  --observed-at 2026-01-02T00:00:00Z \
  --retrieved-at 2026-01-03T00:00:00Z \
  --evaluated-at 2026-01-04T00:00:00Z > applicability.json
```

The bundled example contains two synthetic matches, not real vulnerabilities.
To hand one candidate to MAGI, repeat the command without the redirection and
add `--review-candidate CANDIDATE_ID --round-id review-01 > request.json`, using
a candidate ID from the report and the same key and timestamps. This preserves
the original Trivy candidate identity and adds one **UNVALIDATED** version
comparison observation. Use [manual review](manual-review.md) or the
[experimental isolated client runner](automated-review.md) with that request.
Review package names, versions and other metadata before any provider transfer.
The comparison is not a participant vote.

## Real authorized input

1. Obtain original Trivy schema-2 JSON and configure the exact approved
   artifact scope as in [scanner import](scanner-import.md). The original
   report is imported again; an editable normalized report is not accepted.
2. Obtain OSV JSON through an approved source/mirror or the OSV API outside
   this command. Supply one vulnerability record or one query-response object
   containing `vulns` (an empty response is treated as missing evidence).
   Do not transfer private package names, source or inventory without approval.
   Retain the original records, retrieval logs and provenance locally.
3. Provide the actual scan, retrieval and evaluation timestamps with explicit
   timezone offsets. The example uses fixed historical values for reproducibility;
   real evaluations must use actual times. Default maximum snapshot age is
   seven days (configurable 1–365 days with `--max-age-days`).
   This is a freshness check on operator-declared times, not a trusted clock
   or proof of origin.
4. Inspect per-record results, verify vendor information and actual installed
   artifact/version/configuration, and submit the resulting observations to
   independent reviewers. Retest after remediation.

The report binds inputs by scope, scanner and advisory SHA-256, records
retrieval/evaluation times and record indexes/IDs, and preserves candidate
identity. Keep the original input files securely for reproducibility. Raw
advisory prose, references, pagination tokens, raw paths, HMAC key and scanner
traffic are not forwarded. Package metadata is retained and may itself be
sensitive. No source authenticity, signature or complete inventory is attested.

## Supported comparison semantics

| Ecosystem | Supported | Deliberately unsupported |
| --- | --- | --- |
| PyPI (Trivy pip, pipenv, poetry, uv, python-pkg) | Canonicalized package names; PEP 440 versions; explicit version lists; ECOSYSTEM introduced/fixed/last_affected events, including reopened intervals | Local/downstream installed builds, GIT/SEMVER/limit ranges, unparseable or ambiguous event sequences |
| Maven (Trivy jar, pom, maven) | Exact group:artifact and exact strings from explicit affected version lists | Maven version ordering, qualifier equivalence, range comparison |
| Other types (including OS packages) | None yet | Backport/distro rules and other ecosystem comparators |

An advisory must match the scanner's vulnerability ID directly or in its
direct aliases **and** the same ecosystem and package. Alias chains, fuzzy
matching, PURL-only matching and CVE-only correlation are not supported.
Exact explicit version lists and supported ranges are unioned within a
record. PyPI fixed endpoints are exclusive; last_affected is inclusive;
introduced "0" denotes an unbounded lower end. Python version ordering uses
the `packaging` dependency rather than lexical comparison or a home-grown
PEP 440 implementation.

| Relation | Meaning |
| --- | --- |
| VERSION_MATCH | All eligible supplied matching records indicate the version is affected |
| NO_VERSION_MATCH | All eligible supplied matching records can be compared and exclude the supplied version; **not** a safety verdict |
| INCONCLUSIVE | Relevant records cannot be fully interpreted or disagree |
| UNVERIFIED | Unsupported package, missing/withdrawn-only record, stale or explicitly paginated snapshot |

A withdrawn record is excluded. A non-empty pagination token or expired
snapshot prevents positive and negative top-level comparisons, even if
individual record comparisons can be displayed. No pagination token does
not prove completeness. All relation values are observation metadata, not
MAGI finding status or evidence validation. A version match can be a false
positive because of configuration, unreachable code, backports or false
scanner input; a non-match can miss other advisories or unknown weaknesses.

Inputs are bounded: 32 MiB each for scanner and advisory data, 4,096 OSV
records, 128 affected entries/aliases per record, 10,000 versions per
affected entry, 32 ranges and 256 events per range, 128 records per alias,
32 matches per candidate, and a bounded comparison-work budget. Duplicate
JSON keys and record IDs, invalid timestamps, oversize or ambiguous
documents fail without a partial comparison.

Exit codes: 0 = report produced (including inconclusive/unverified relations),
2 = invalid input or scope, 3 = report produced with scanner import warnings,
stale snapshot or pagination. Exit 0 never means a vulnerability-free system.
Inspect `counts`, per-candidate `relation` and `reason`, and source records.

## References and limitations

- [OSV schema](https://ossf.github.io/osv-schema/)
- [OSV API](https://google.github.io/osv.dev/api/)
- [PEP 440 version handling](https://packaging.pypa.io/en/stable/version.html)

The initial implementation is offline and tested with synthetic records.
Live API retrieval, vendor verification, complete SBOM inventory, full
Maven and OS version comparators, and real Trivy integration acceptance
remain future work. The consensus policy is unchanged.
