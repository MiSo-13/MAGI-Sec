# Manual independent review (stage 2A)

This workflow runs the same deterministic collector for verdicts from independently
operated Codex or Claude Code sessions (or other compatible reviewers). It does not
launch agents, attest session isolation, execute tests, send requests to any provider,
or scan a target. Use synthetic or explicitly authorized, minimized inputs; redact
any secrets, customer data and sensitive source excerpts before supplying them.

For several detector sources and candidate requests, use the [integrated offline assessment workflow](assessment-workflow.md). Each participant still receives just one scoped request; prepare/collect does not launch or isolate the sessions.

## 1. Install the project and shared skill

From a trusted MAGI-Sec checkout with Python 3.12+:

```bash
python -m pip install .
magi-sec install-skill --project /path/to/authorized-project --client both
```

Use `--client codex` or `--client claude` for a single client. This copies the same
canonical skill to the consuming project's `.agents/skills/magi-review/` and/or
`.claude/skills/magi-review/`. Installing a matching skill is a no-op; a conflict
is refused before either destination is modified. No existing files are overwritten.
The default source is the canonical skill bundled in the trusted installed
package; installation works from any directory. Explicitly select a trusted
checkout using `--checkout /path/to/MAGI-Sec` if desired. A failed explicit
checkout does not fall back to embedded skills. The installer expects an
existing project directory and no concurrent hostile filesystem modifications. It does not download anything or
install clients, and is not an atomic multi-directory transaction if a disk error occurs.
If a conflict occurs, inspect and resolve it manually before retrying.

Discovery follows the documented [Codex project skill
layout](https://developers.openai.com/codex/skills) and [Claude Code skill
layout](https://code.claude.com/docs/en/skills). The local installer and file
layout are tested; real client discovery, invocation and session isolation
are not yet verified as part of this stage.

## 2. Collect independent verdicts

- Prepare one request JSON using `examples/manual-review/request.json` as the shape.
  Choose a scope, candidate and unique round ID, specify the exact authorized local
  source scope separately, and include only redacted observation references.
- Open three fresh, independent client sessions. Give each the same request and
  source scope, a distinct role (MAGI-01/02/03) and a unique run ID. Keep peer
  output out of each session's context and accessible workspace. Do not reuse
  conversation history. If you cannot ensure this, record the limitation.
- In Codex invoke the skill as `$magi-review`; in Claude Code use `/magi-review`.
  Ask for one JSON verdict, using the assigned role and run ID. Follow the skill's
  [versioned output contract](../skills/magi-review/references/verdict.md).
  Review/redact outputs before saving them; the collector bounds and validates
  structure, but cannot reliably detect secrets in arbitrary free text.
- Save verdicts separately outside the other sessions' scope. The collector
  receives them only after the initial opinions are complete. For example,
  save under your own ignored `runs/` directory, not in source control.
- Confirm any provider usage/data-transfer choices before sharing code with hosted
  clients. MAGI itself performs no provider login, model call or external transfer.

This manual path does not automate model startup, approval enforcement or isolation.
It is not equivalent to a policy-enforced autonomous harness.

## 3. Run the deterministic collector

The following example uses committed, handwritten synthetic verdicts, not real
client execution. Run from the MAGI-Sec checkout:

```bash
magi-sec review \
  --request examples/manual-review/request.json \
  --analyzer examples/manual-review/analyzer.json \
  --verifier examples/manual-review/verifier.json \
  --auditor examples/manual-review/auditor.json
```

Expected: POTENTIAL, two VULNERABLE votes and one ABSTAIN. The JSON report
(`magi-review-report/1`) includes all three assessment states and rationales,
evidence metadata, the policy version, reason, votes and coverage. An omitted
or missing verdict file is UNAVAILABLE; malformed, oversized, wrong-identity or
duplicate-run-ID results are INVALID; unreadable files are FAILED. Those states
never vote. Every JSON input is at most 64 KiB. Unknown or duplicate fields and
unrecognized evidence IDs are rejected; initial assessments cannot attest
trusted validation or completed coverage. Duplicate run IDs invalidate all
matching roles. Regular files only; symlink inputs are rejected.

The command writes a report to standard output. To retain a redacted report, redirect
to a user-controlled private directory; do not publish sensitive results.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Report produced (or skill installed/already identical), regardless of finding status |
| 2 | Invalid/unreadable request, command usage or installation error |

The report's status is separate from the process exit code. Without a trusted
verification boundary this CLI can produce POTENTIAL or INCONCLUSIVE, never
CONFIRMED or a verified NOT_DETECTED. The application API allows a trusted
Python caller to supply separately validated evidence and coverage, but this manual
CLI cannot. Human review is still required. The [offline Nuclei importer](nuclei-import.md) can generate these review requests from existing scan results; see the [experimental automated CLI](automated-review.md) for optional hosted text inference (live validation pending).
