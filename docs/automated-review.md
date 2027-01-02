# Experimental automated review (stage 2B)

MAGI can launch three fresh **text-only** client sessions and evaluate their
individual verdicts after all available results have returned. The role-specific
provider may be Codex or Claude Code; no other client is necessary for
single-provider use. This is an experimental adapter, not a released or validated
autonomous scanner. Keep the [manual review](manual-review.md) workflow for other
platforms or when the requirements below cannot be met.

Passing the native Windows/macOS offline tests does not enable this runner.
The [Codex Windows sandbox](https://learn.chatgpt.com/docs/windows/windows-sandbox)
and [Claude Code command sandbox](https://code.claude.com/docs/en/sandboxing)
are not verified whole-client isolation backends for MAGI. A future native
backend must enforce fresh per-role workspaces, no host credentials or project
reads beyond explicitly supplied input, tool/config isolation, offline probes,
explicit hosted transfer and bounded process-tree termination. It must pass
real local positive/negative isolation and client acceptance tests before
activation. Until then use manual review, or run the entire harness in an
operator-controlled Linux environment that passes the existing isolation probe.

## Requirements and authentication

- Linux with Python 3.12+, a trusted native Bubblewrap binary (`bwrap`) supporting
  user/PID/mount namespaces, and trusted native ELF client binaries. Browser
  sessions, JavaScript/shell wrappers and arbitrary client commands are not supported.
  If a package installation provides a wrapper, specify the actual native client
  binary via `--codex-bin` or `--claude-bin`. The binary must be trusted.
- Codex CLI 0.172.0+ (including the locally inspected 0.172.0-alpha.2) with all
  checked control flags and feature toggles; Claude Code 2.1.268+ with the required
  flags. These are experimental capability floors, **not** verified compatibility
  ranges. A version alone never passes the capability probe.
- Set one provider credential through your own trusted environment, **not** a
  command argument, config file in the repository, or MAGI report. Codex uses
  `CODEX_API_KEY` or, if absent, `OPENAI_API_KEY`; Claude uses
  `ANTHROPIC_API_KEY`. Existing subscription login stores are intentionally not
  copied/bound into fresh sandboxes; this stage does not support their reuse.
  Hosted invocations can incur separate API charges. A client can make multiple
  API requests per invocation. No automatic retries are performed by MAGI;
  the runner limits client invocations and elapsed time, not the provider's bill
  or network request count. Use a provider-side spending limit where available.

From a trusted checkout:

```bash
python -m pip install .
magi-sec doctor --client codex
magi-sec doctor --client claude
```

The doctor runs version/help/capability probes in fresh namespaces with the
network disconnected, without credentials or review data. Use only the chosen
client; `--client both` checks both. The existing `ready`, `client_version`
and `diagnostic` fields retain their meanings. Additional fixed fields
`failed_stage`, `detail`, `missing_controls` and `next_action` distinguish
binary resolution, version, process failures and required control options
without exposing paths, raw process output or credential values. Missing
controls are names from MAGI's required-option inventory only. An option with
the same prefix is not a substitute. A failed probe stops that client's
checks; it is never retried with weaker isolation.

If preparing for hosted execution, optionally check whether the selected
provider credential environment variable is nonempty:

```bash
magi-sec doctor --client codex --check-hosted-config
```

`credential_state` is `NOT_CHECKED` by default, or `MISSING` /
`PRESENT_UNVERIFIED` when explicitly requested. Only the selected
providers' expected environment variables are considered. No credential
value is printed or passed to the version/help probes, and no login,
provider API call or authentication verification is performed. A value
being present does not mean it is valid. `hosted_inference_tested` is
always false. Exit 0 means only `requested_checks_passed` is true for
the selected clients; exit 2 means a requested check failed (including
missing credentials when the optional flag is selected). `ready` remains
the local capability result, even if a requested credential check fails.

| `next_action` | What to check |
| --- | --- |
| `USE_LINUX_OR_MANUAL_REVIEW` | Use a supported Linux host or the manual workflow. |
| `SELECT_TRUSTED_NATIVE_CLIENT` | Find the real native client, not a Node/shell wrapper. Supply the explicitly trusted native binary path if needed. |
| `VERIFY_APPROVED_BUBBLEWRAP_INSTALLATION` | Confirm the approved native Bubblewrap installation and permissions. |
| `VERIFY_CLIENT_VERSION_AND_FORMAT` | Check the documented version floor and version output shape. |
| `VERIFY_REQUIRED_CLIENT_CONTROLS` | Review the missing required flags/toggles and the supported client build. |
| `VERIFY_ISOLATION_AND_CLIENT_PROBE` | Check the reported probe stage/transport detail and namespace support. Some container hosts deny network namespace creation. |
| `CONFIGURE_PROVIDER_ENVIRONMENT` | Provide the selected provider credential via a trusted local environment, if authorized. |
| `CHECK_HOSTED_CONFIG_IF_NEEDED` | Local probe passed; optionally check hosted credential presence. |
| `REVIEW_HOSTED_TRANSFER_AND_COST_BEFORE_EXECUTION` | Local and requested presence checks passed; actual usage still requires consent and real validation. |

A failure is not automatically attributed to the sandbox; a nonzero probe
may reflect several causes. These diagnostics are not a security attestation
or a replacement for actual skill/inference validation. Do not disable
isolation to make a probe pass.

## Run a review

For a sealed multi-detector assessment instead of a single request, use the
[bounded hosted batch workflow](batch-review.md).

Prepare a minimized, redacted request as in the
[manual request contract](manual-review.md). MAGI will not open your project files,
run source code, perform active verification or scan anything. The request's
candidate identity and observations are the only assessment data sent to the
selected hosted client; do not add secrets, personal data, sensitive source, or
unapproved third-party content. Confirm that your provider's data-processing
policy permits the transfer. The following example uses synthetic observations.

Codex-only:

```bash
magi-sec run --request examples/manual-review/request.json \
  --client codex --allow-provider-transfer
```

Claude-only:

```bash
magi-sec run --request examples/manual-review/request.json \
  --client claude --allow-provider-transfer
```

Mixed (two Codex roles, one Claude role):

```bash
magi-sec run --request examples/manual-review/request.json \
  --client codex --auditor claude --allow-provider-transfer
```

Override any role with `--analyzer`, `--verifier`, `--auditor`. Optional
`--codex-model` and `--claude-model` select a provider's model identifier (otherwise
each provider's default); the requested identifier is recorded, not asserted
as the actual model version. `--timeout 120` defaults to 120 seconds per model
session (1–300); local capability probes have an independent 8-second timeout
per subprocess. Credentials are not read or clients constructed without
`--allow-provider-transfer`.

Each role gets the same normalized candidate and observation data, a distinct
role instruction and a new run ID. They run sequentially in separate namespaces;
no earlier verdict or session path is passed to another participant. The result
contract is shared with the manual skill, but the automatic adapter uses a
purpose-built text-only prompt, not client-native skill invocation.

## Execution boundary and limits

- Every launch requires bubblewrap; there is no direct, unsandboxed subprocess
  fallback. A private PID, user, IPC, UTS and mount namespace, fresh size-limited
  temporary home/work/tmp, no further user namespaces, no host home/project or
  other role output, and read-only runtime library/DNS/CA mounts are used.
  Host /bin and /usr/bin are not mounted and only the selected native client is on PATH;
  read-only system library directories may contain runtime helpers. No user configuration,
  plugins or session logs are mounted.
- Codex uses read-only mode, no persisted session, no user config/rules, no
  approval escalation, disabled shell/unified-exec, web search, browser,
  apps, hooks, plugin, memory, MCP and subagent features/configuration.
  Claude uses bare print mode, no session persistence, no built-in or MCP tools,
  no slash commands or browser, no custom settings sources, and a two-turn limit.
  The launcher verifies documented flags and required Codex toggles before
  execution. It trusts the installed binary to enforce its tool controls.
- In live mode, the CLI process **shares the host network** for provider
  authentication/inference. This is not an OS destination allowlist. MAGI does
  not grant active assessment authority or claim to contain compromised client
  binaries. Use an externally network-restricted environment if required.
  No assessed target is mounted and no active testing tools are enabled.
  The consent flag authorizes hosted text inference only, not arbitrary scans.
  Live capability probes also use this namespace mode, with no credentials or
  review data; the standalone doctor never silently switches network modes.
- Input and output are bounded, combined stdout/stderr is capped at 256 KiB,
  a timeout stops the process group and sandbox, and every response must match
  its assigned role/round/run ID and known evidence IDs. The runner discards
  raw stderr and rejects literal/JSON-escaped echoes of its selected credential.
  This is not a general secret detector. Redact all assessment input/output.
- The launcher records missing credentials as AUTH_FAILED, missing/unsupported
  clients or a failed capability probe as UNAVAILABLE, timeout as TIMEOUT,
  malformed/oversized output as INVALID, and unknown nonzero client exits as
  FAILED. A failed provider login after launch may fall in the latter category;
  raw error text is not retained. Cancellation stops remaining launches.
  Unsuccessful sessions have no vote. No failure is treated as safety.

The report retains the policy and decision contract and adds execution metadata:
client, requested model, client version, role, assigned run ID, state and a
fixed diagnostic. `session_isolation: not_attested` remains because the launcher
cannot certify provider-side independence or model behavior. No model vote can
attest validated evidence or completed coverage: in this workflow outputs
remain POTENTIAL or INCONCLUSIVE, not confirmed vulnerabilities or verified
non-detection. Follow up through a trusted verification boundary.

Exit codes: 0 = report produced regardless of verdict or failed roles; 2 =
invalid command/request, missing consent, or failed doctor; 130 = cancelled
(review report retained where the coordinator handled the interruption).

## Validation status and release gate

- Local deterministic unit tests cover single-client and mixed selection,
  distinct generated session IDs, timeout/output limits, cancellation,
  missing auth or client, malformed identity, provider metadata spoofing,
  capability and consent gates, and restricted command/environment construction.
- In the development environment, the installed Codex CLI 0.172.0-alpha.2
  completed version, help and feature-toggle probes in the live-mode mount/PID
  namespace without credentials or review prompts. A local native fixture
  established that the working checkout and host shell were not visible.
  The standalone offline doctor failed because this environment does not permit
  Bubblewrap's network namespace setup; Claude Code was absent.
- **No real hosted Codex or Claude inference has been exercised.** A mock result
  does not establish interoperability. Before release, test a clean authorized
  environment with actual client versions, confirm native skill discovery/use
  separately, exercise real Codex-only/Claude-only/mixed benign fixtures, and
  verify output shape, authentication behavior, tool restrictions and isolation.
  Provider credentials and usage approval are required for that release gate.

Official references: [Codex CLI](https://developers.openai.com/codex/cli/reference),
[Codex non-interactive mode](https://developers.openai.com/codex/noninteractive),
[Claude Code CLI](https://code.claude.com/docs/en/cli-reference).
