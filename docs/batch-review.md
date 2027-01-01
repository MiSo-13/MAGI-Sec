# Experimental hosted assessment batch

The [offline assessment workspace](assessment-workflow.md) prepares authorized,
normalized detector results and one immutable review request per candidate.
`assessment-run` connects those requests to the existing
[isolated Codex/Claude Code adapter](automated-review.md). It does not execute
scanners, access the assessed source tree, run verification tests, or validate
vulnerabilities. Hosted inference is opt-in; real client authentication and
inference compatibility remain unverified release gates.

For the fixed labeled fixture corpus instead of detector-imported candidates,
use [benchmark-run](local-benchmark.md#optional-hosted-reviewer-integration),
which shares the same bounded session runner but requires the built-in
fixture oracle to reproduce every request before any provider transfer.

## Preview first (offline)

Use the prepared synthetic bundle from the offline guide, or an explicitly
authorized and redacted bundle. Keep the same HMAC key used to prepare it.
Inspect the request JSON files and source/coverage warnings before transfer.

```bash
magi-sec assessment-run --run-dir runs/synthetic-assessment \
  --all-candidates --client codex --auditor claude \
  --max-sessions 24 --max-seconds 600 --dry-run
```

Preview checks the entire manifest seal, all bound reports/advisories/requests,
candidate identities and policy version, even for unselected candidates. It
prints a JSON plan (including the manifest seal, exact candidate IDs, selected
role/client/model, session count and budgets), requires no client installation,
reads no provider credentials, and makes no provider or scanner calls. It
does not authorize any subsequent transfer. A live invocation repeats the
integrity and budget checks; confirm it uses the same reviewed bundle and
selection. The seal is not a proof of authorization or scanner origin.

### Inspect the application prompt workload

`prompt_workload.planned` in the dry-run (also under
`assessment-start.preview`) reports the number and exact UTF-8 byte size of
the application prompts MAGI constructs for the selected roles, including
`by_client` totals and `max_single_prompt_bytes`. It applies to metadata-only,
single source-context and multi-candidate source-plan reviews. The source
plan's existing byte counts are included, not an additional workload.
`transport_prompt_limit_bytes` shows the existing 128 KiB per-prompt adapter
limit; `over_transport_limit_roles` and `oversized_roles` identify
prompts exceeding it. Narrow the authorized source selection or revise the
plan before approving execution; the adapter's existing limit is unchanged.

A resume preview additionally reports `resume_eligible` and
`excluded_from_resume`: completed and attempt-exhausted roles are both
excluded, so this difference is not necessarily a cost saving. The sealed
hosted report includes the same data in `execution.prompt_workload` plus
`dispatched_attempts`, the planned prompt sizes associated with roles
that entered the adapter in this invocation (including failed attempts).
Markdown reports summarize these counts. They are not measured network
traffic, provider tokens, requests or charges. Provider-side prompt
augmentation, output, caching and internal retries are not measured;
no token or spending cap is enforced by this accounting. No raw prompt
is retained by the measurement, and existing checkpoint bindings and
transfer approvals are unchanged.

## Optional review effort presets

Omit explicit selection with `--mode light` to preview a small deterministic
triage selection (default nine sessions); `--mode deep` defaults to all
candidates (96 sessions; refuses if over budget). Explicit selections or
budget options override the presets, and all three roles and existing transfer
approval rules apply. Other prepared candidates remain unreviewed in the
report. See the [review modes guide (Korean)](review-modes.ko.md).

## Run only after approving data transfer

Use the isolated native Linux clients and credentials described in the
[automated review guide](automated-review.md). Set only the chosen provider
credentials through your trusted environment; never store them in a plan.
The existing subscription login store is not supported by this adapter.
Provider API charges may apply. Example for a mixed configuration:

```bash
umask 077
magi-sec assessment-run --run-dir runs/synthetic-assessment \
  --all-candidates --client codex --auditor claude \
  --max-sessions 24 --max-seconds 600 --timeout 120 \
  --allow-provider-transfer > runs/hosted-report.json
```

- Codex only: `--client codex`. Claude only: `--client claude`. Each role
  may be overridden with `--analyzer`, `--verifier`, or `--auditor`; only
  selected clients are constructed. Optional model and native binary options
  are identical to the single-candidate `run` command.
- Instead of `--all-candidates`, use repeatable `--candidate EXACT_ID`
  values from the sealed manifest. Unknown or duplicate IDs are rejected.
  A full three-role group is planned per selected candidate; nothing is
  silently truncated or added in response to model output.
- Use `--format markdown` for an alternative output format **instead of**
  a JSON live run. Without a checkpoint, running the command twice invokes
  the clients twice; preview always returns JSON. Use the opt-in
  [checkpoint workflow below](#resume-an-interrupted-review-optional) to
  avoid repeating completed roles.
- No existing manual verdict is read, mixed into the automatic consensus,
  or overwritten. Each invocation emits one aggregate report to stdout and
  keeps the prepared bundle unchanged. Without explicit checkpoint resume,
  it is a distinct pass.

## Resume an interrupted review (optional)

Use a new private directory on an operator-controlled **local POSIX filesystem**
outside the prepared bundle and assessed repository. Keep the same key,
bundle, selection, profile, role/client/model settings, binary options,
budgets, and any sealed source plan/context. For example:

```bash
umask 077
magi-sec assessment-run --run-dir runs/synthetic-assessment \
  --all-candidates --client codex --auditor claude \
  --checkpoint-dir runs/hosted-checkpoint --dry-run
# After transfer approval (dry run does not create the directory):
magi-sec assessment-run --run-dir runs/synthetic-assessment \
  --all-candidates --client codex --auditor claude \
  --checkpoint-dir runs/hosted-checkpoint --allow-provider-transfer \
  > runs/hosted-first.json

# Inspect the exact checkpoint; no provider calls, including in-flight roles:
magi-sec assessment-run --run-dir runs/synthetic-assessment \
  --all-candidates --client codex --auditor claude \
  --resume-checkpoint runs/hosted-checkpoint --dry-run
# Copy checkpoint.checkpoint_hmac_sha256 from the resume preview:
magi-sec assessment-run --run-dir runs/synthetic-assessment \
  --all-candidates --client codex --auditor claude \
  --resume-checkpoint runs/hosted-checkpoint \
  --approved-checkpoint "$APPROVED_CHECKPOINT" --allow-provider-transfer \
  > runs/hosted-resumed.json
```

- Only completed, validated verdicts (including abstentions) are reused.
  Pending/failed/in-flight roles receive fresh independent session IDs.
  Failed sessions do not vote. The exact checkpoint state seal and fresh
  transfer consent are required for every live resume; source-context,
  source-plan and applicable profile approvals still apply.
- The original plan's `planned_sessions` does not change. The preview's
  `checkpoint.retryable_roles` is the maximum new session attempts for this
  invocation; `completed_roles`, `remaining_roles`, `exhausted_roles`,
  `in_flight_roles` and `total_attempts` show cumulative progress. An
  invocation attempts each eligible role at most once, with at most three
  attempts per role across that checkpoint. No automatic retries, and no
  provider initialization when no role can be dispatched.
- Resume dry-run adds `checkpoint.recovery`: `max_new_session_attempts`
  is the upper bound on new adapter attempts in the next approved invocation,
  not the full original role count, API requests, token usage or cost.
  `completed_roles_to_reuse` counts previously validated verdicts (including
  abstentions). Only incomplete candidates are listed, with completed roles
  to preserve and the remaining roles' saved state, attempts used/remaining,
  eligibility and fixed operator advice. Fully completed candidates are
  counted rather than repeated. An `IN_FLIGHT` marker means the previous
  call's outcome is uncertain, even when attempts are exhausted. Inspect
  the state and costs before approving a retry. A preview with zero eligible
  roles is valid and can show exhausted roles or report regeneration only;
  exit 0 is not approval or successful security verification.
- For a previously saved hosted report, `assessment-status --report ...`
  separates selected incomplete candidates from unselected candidates in
  `hosted_review` and annotates the incomplete role inventory. Dispatch
  means entry into the adapter, not proof of a billed API call. The status
  checks that selection, role states and dispatch counts agree with the
  sealed report; it never reads a current checkpoint. `REPORT_SNAPSHOT_ONLY`
  is historical metadata, not a resume decision. Use the matching resume
  dry-run for current attempt eligibility and any subsequent fresh approval.
- The checkpoint binds the verified assessment, policy and exact requested
  execution configuration, including approved source context/plan seals.
  Changing these requires a new checkpoint; votes are not transferred across
  assessments or rounds. It does not attest actual installed provider
  executable contents, resolved model versions or credentials.
- Private files retain normalized verdict enums, existing evidence IDs,
  harness-generated session IDs, states and attempt counts; no raw response,
  rationale, source slices, credentials or HMAC key. State is authenticated,
  written by atomic replacement and fsynced before and after each dispatch.
  A nonblocking local lock rejects concurrent execution/resume. Do not publish,
  copy over, edit or roll back these files. HMAC detects tampering without the
  key, not rollback to an earlier authentic state.
- A crash during or immediately after a provider call may leave an
  `IN_FLIGHT` role even if the remote provider already billed it. Resume may
  call it again after approval; remote exactly-once execution is not promised.
  Attempts are counted before adapter entry. All failed/in-flight attempts may
  already have incurred cost. These limits are local session limits, not a
  token or monetary cap. Each explicit invocation has a fresh time budget.
- A fully completed checkpoint can regenerate JSON or Markdown without calling
  providers, with fresh approval of that exact state. Reports retain the normal
  coverage/evidence caveats. Use a fresh output filename to preserve earlier
  reports. Delete the entire checkpoint manually only when no longer needed.

## Optional source context for one candidate

The default batch transfers normalized metadata only. A single explicitly
selected snapshot-anchored source-review candidate can receive an approved
sealed source selection instead via `--source-context`, `--source-location`
and `--approved-context`. See the [source-context review guide (Korean)](source-context-review.ko.md).
For multiple candidates from one anchored source, create a
[`source-review-plan`](source-review-plan.ko.md) and use it as the selection
in `assessment-run --source-review-plan`. The private plan binds the exact
selection, source slices and total prompt byte budget to the assessment.
A live plan requires its own seal approval. The client still cannot access
the original repository, tools or peer votes.
A context seal is recorded without code, and does not establish evidence validation.

## Budgets, isolation and partial results

| Option | Default | Enforced limit |
| --- | ---: | --- |
| `--max-sessions` | 24 | 3–300; planned roles across selected candidates |
| `--max-seconds` | 600 | 1–3600 seconds for the hosted batch execution |
| `--timeout` | 120 | 1–300 seconds per inference subprocess |

The selected candidate count times three must fit the session limit before
any client is constructed. Each invocation uses at most one sequential session per role,
never automatically retries, and uses a shared monotonic deadline for capability probes
and inference subprocesses. Each subprocess timeout is clipped to the
remaining batch budget; subsequent roles/candidates are not dispatched once
the deadline is exhausted. Offline preparation/verification and final output
rendering are outside the hosted budget. Process start/cleanup and local report
construction can add small overhead. A dispatched session means the adapter
was entered, not necessarily that a provider call occurred. Probes are cached
per client in a batch; they are not inference sessions. A single client
invocation can make multiple API requests. These are not token, HTTP request,
or monetary limits; use provider-side spending controls separately.

Each session gets a distinct generated ID, a fresh private Bubblewrap
namespace, a role-specific prompt and the same normalized candidate request.
No project, raw scanner report, HMAC key, peer response or login store is
mounted/passed. The existing adapter disables tools and prevents direct
unsandboxed fallback. The native client is trusted and live inference shares
the host network (not an OS-level destination allowlist). Review any sensitive
metadata before transfer; redaction is not a guarantee against disclosure.
Provider-side independence is not attested. No actual target scan is authorized
by the transfer flag.

Missing credentials, unsupported binaries, failed capability probes, client
errors, timeouts and invalid output are recorded independently. Other roles
continue unless cancellation or the shared deadline stops the pass.
An interruption handled during a session cancels subsequent sessions and
returns all available results; interruption outside the coordinator, process
termination or I/O failure can leave no report. Unselected candidates remain
INCONCLUSIVE with UNAVAILABLE roles and are explicitly marked not selected.

## Reporting and interpretation

The JSON report reuses the offline aggregate schema, with optional top-level
`execution` and per-finding `execution` metadata: the selection, limits,
dispatched count, stop reason, elapsed time, requested configuration,
client version, role state and fixed diagnostic. Markdown includes a role
state table. Raw model free text and claimed provider/model names are
discarded, and generated run IDs remain keyed digests; response digests
are null in this mode because raw responses are not retained. Treat the
report as sensitive and preserve it privately. It is a summary, not a
provider attestation or proof of integrity of the resulting votes.

The unchanged consensus policy treats an unvalidated positive majority as
POTENTIAL and does not produce CONFIRMED or verified NOT_DETECTED from these
inputs. Unselected, failed or negative-only reviews do not establish safety.
The example plans eight candidates and 24 sessions, not eight confirmed issues.

Exit codes:
- 0: valid offline preview, or full live aggregate without incomplete
  sources/participants. No security pass is implied.
- 2: invalid inputs, integrity/configuration/budget failure, or missing
  transfer consent.
- 3: live aggregate with warning sources, unselected/incomplete/failed roles
  or exhausted deadline. The partial report is useful; inspect it.
- 130: cancelled; partial report when interruption was handled during review.

Default tests use only synthetic client responses and local process fixtures,
never hosted inference or live targets. Verify actual authorized Codex-only,
Claude-only and mixed client runs before declaring production compatibility.

For historical comparison without re-invoking clients, save the final JSON aggregate.
Current outputs contain a seal over the final execution metadata; see the
[retest comparison guide](assessment-retest.md). Legacy unsealed hosted reports
cannot be retroactively authenticated.
