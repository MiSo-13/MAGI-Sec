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

## Optional incremental relationship hints

This is an input for separate offline context preparation, not an output
of a candidate discovery session. With the current approved snapshot,
the operator may provide a small JSON document containing exactly:

- `schema_version`: `magi-source-relations/1`
- `snapshot_hmac_sha256`: actual current snapshot seal
- `origin`: codegraph, ast-grep, manual or other (declared, not verified)
- `edges`: up to 256 objects with `kind` (CALL/IMPORT/REFERENCE) and
  `source` and `target` endpoints, each exactly `path`, `start_line`,
  `end_line` of an approved inclusive source range.

Do not invent edges or use an index outside the approved snapshot. Reuse
exact endpoint coordinates for the same symbol across edges. The operator
may pass this private file to `source-context --git-diff ... --relations ...`.
Check selection warnings and exact sealed context before any transfer.
Without hints use the old diff-only path, not an automatically installed
tool. An isolated discovery session must not modify this context,
its relationships, or any previously collected votes.
