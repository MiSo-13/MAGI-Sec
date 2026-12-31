# Source discovery proposal contract: magi-source-candidates/1

Emit one JSON object, UTF-8, with the following exact fields. Maximum
document size: 64 KiB. Maximum 256 proposal rows. No duplicate JSON keys.

```json
{
  "schema_version": "magi-source-candidates/1",
  "state": "COMPLETED",
  "candidates": [
    {
      "path": "src/example.py",
      "start_line": 10,
      "end_line": 11,
      "cwe_id": "CWE-862",
      "severity": "medium"
    }
  ]
}
```

- `state`: COMPLETED, PARTIAL or FAILED. FAILED requires zero candidates.
  Empty COMPLETED is not a clean security assessment.
- `path`: relative POSIX path under the authorized source scope; no
  absolute paths, parent traversal, symlinks or secret files.
- `start_line`, `end_line`: inclusive, positive integer line numbers in
  order (1–10,000,000). They are claims, not verified source positions.
- `cwe_id`: uppercase CWE-numeric identifier or UNKNOWN; no CVE claims.
- `severity`: unknown, low, medium, high or critical, provisional only.

Do not add other fields, source snippets, evidence validation assertions,
participant roles/votes, commands or exploit instructions. The trusted
operator declares the review engine/model label, checklist revision, scope,
and observation time separately on import. Keep the raw report private.
