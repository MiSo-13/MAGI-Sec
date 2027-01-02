# Architecture and consensus contract (design)

The consensus domain, offline result collector and canonical review skill with project-local installer are implemented. An experimental independent-session launcher for tool-disabled hosted text review is implemented; see [automated review](automated-review.md). Real provider validation and constrained active scanner integration remain release gates. A fixed synthetic [Semgrep CE acceptance lab](semgrep-lab.md) validates real SAST output. A fixed [Trivy SBOM acceptance lab](trivy-lab.md) validates actual SCA output against a selected advisory. Offline Nuclei, Semgrep, Trivy, Gitleaks and Checkov adapters are implemented (including Trivy config); see [multi-detector evidence workflow](scanner-import.md). See [manual review](manual-review.md). See the [implemented policy, precedence and usage](consensus.md). See [product requirements](requirements.md) for acceptance gates.

## Layers and dependency direction

- Domain: assessment scope, candidate finding identity, independent verdicts, evidence references, and deterministic consensus policy.
- Application: plans assessments, distributes work, enforces lifecycle and budgets, collects independent results and invokes consensus.
- Ports: provider, source analysis, test execution, evidence store and reporting contracts.
- Adapters: optional AI provider/agent clients, analysis tools, local test runner, CLI and report serializers.
- Skills: version-controlled procedural knowledge loaded by participants, not execution-time authority.

Domain code must not depend on model SDKs, HTTP, process execution, or storage. Policy enforcement sits between adapters and every active tool action.

## Command and local input boundaries

`magi_sec.cli` is the stable entry point and registry for public
commands. The `commands` package groups review/client setup, detector imports
and labs, source workflows, assessment and benchmark commands. Shared CLI
argument handling, per-role client configuration and evidence-key loading
live in `commands.common`; individual commands still enforce their own
approval and error-reporting boundaries.

`adapters.detector_import` owns the seven-detector offline input dispatch and
per-detector size limits used by both `scan-import` and assessment preparation.
The caller retains its own file-open, scope/option validation and aggregate
input-budget responsibilities, including verified source snapshot loading.
`adapters.artifact_codec` centralizes canonical JSON, digest and bounded
assessment document reads; HMAC domains and existing report formats remain
unchanged. The local document and skill boundaries reject unexpected
visible reparse-point entries and ambiguous native Windows paths. New
assessment source aliases must be portable filenames. Windows POSIX-mode
arguments are not an ACL attestation; use private local directories.
Semgrep/Gitleaks and unanchored AI proposals may normalize explicitly selected Windows-relative report
paths as metadata only, retaining scope identity and exact-case matching.
Other scanner/source contracts and Linux isolation boundaries remain
unchanged. These checks grant no execution, installation or provider-transfer
authority and do not change the consensus policy.

## Review effort presets

[Light and Deep](review-modes.ko.md) are optional provider-neutral workload
presets. Light can select a deterministic bounded subset of an authenticated
candidate inventory based on detector-reported label hints; Deep selects all
prepared candidates or fails if over budget. Both dispatch complete three-role
groups. Explicit candidate selections are never truncated. Mode and omitted
counts are recorded in the sealed assessment execution metadata. Source
selection and prompt/time budgets have corresponding optional defaults;
existing scope, approval, evidence, and consensus semantics remain unchanged.
Already sealed source selections are not automatically enlarged or shrunk.

[Custom review profiles](custom-profile.ko.md) use a strict, bounded operator
JSON file loaded only through an explicit path. Validated defaults resolve
from the chosen built-in mode, saved overrides and explicit CLI options.
The profile adapter reuses existing execution ceilings and participant model
validation, and records a domain-separated HMAC reference plus the effective
execution settings in assessment reports. No profile can grant transfer,
scope, provider binary, execution, installation or consensus authority.
Optional live profile pinning rejects configuration drift before client
construction; separately approved source selections remain mandatory.

## Client and detector adapters

The canonical Agent Skills package is consumed by both Codex and Claude Code using their documented project-local discovery paths. The distribution bundles the canonical root `skills/` files directly as package resources. The default installer reads only these installed resources; an explicit trusted checkout remains supported. Both sources share the same preflight and non-overwrite policy. Package installation grants no client, tool installation or execution authority. The offline client doctor reports fixed resolution and capability diagnostics, requires exact option names, and optionally checks selected-provider credential presence without sending or returning the values. Its local capability result is not hosted authentication or inference validation. The harness has experimental local client adapters, with three independently configured sessions (Codex-only, Claude-only or mixed) submitting the same normalized verdict schema. Missing clients and process or model failures are distinct from verdicts. CLAUDE.md imports shared repository guidance from AGENTS.md; client-specific installation and execution mechanics stay outside the domain.

Nuclei is one optional evidence adapter, not the sole detector. Semgrep (SAST), Trivy (SCA), Gitleaks (secret discovery) and Trivy config/Checkov (IaC) use the same provider-neutral `magi-detector-report/1` contract and generate the same review request format. Detector identity, native severity, provenance and scope remain separate; unrelated findings are not merged based on CVE or CWE alone. Offline, scope-checked pseudonymized JSONL ingestion and review-request export are implemented; offline OSV version comparison for existing Trivy candidates is implemented (see [advisory check](advisory-check.md)); authoritative provenance, deployment applicability and a constrained live runner remain future work. The comparison adds only unvalidated observations, not votes. [Gitleaks](gitleaks-import.md) ingests metadata only, uses a keyed source digest in place of a raw report SHA-256 and pseudonymizes unknown rules, paths and commits. It does not validate or use credentials. [IaC adapters](iac-import.md) use a source scope with explicitly declared original root, preserve failing checks separately from pass/skip/error counts, and pseudonymize resource and source identities. They do not attest actual deployment state. Nuclei match data is tagged with provenance and is not an extra MAGI vote. Correlation with code and deployment evidence, required verification coverage, and contradictions remain inputs to consensus. Unknown weaknesses are candidates, not automatically known CVEs. See [R2](requirements.md#r2--nuclei-and-recent-vulnerability-verification) for boundaries and release criteria.

## AI source-review proposals

The optional canonical `magi-discover` skill is deliberately separate from
`magi-review`. In an explicitly authorized, separately controlled client
session, it proposes bounded structured path/line/CWE/severity metadata.
The `source-review` adapter imports `magi-source-candidates/1` using the
existing source scope and normalized detector contract; report and location
identities are keyed, and raw source paths and model prose are not forwarded.
The unanchored mode does not read the claimed file or verify line positions. Neither mode launches a client or establishes coverage. Partial/failed discovery and invalid/out-of-scope rows
remain warnings. Discovery proposals are never participant votes or validated
evidence. Manual reviewers receive separately approved source context in
three fresh sessions. The default hosted metadata-only reviewer is not a
substitute for that context; explicitly approved anchored source selections
can instead be provided to three isolated sessions. See the [source discovery guide](source-discovery.ko.md).

## Private source snapshot anchoring

[Source snapshots](source-snapshot.ko.md) capture only explicitly selected
regular UTF-8 files within a declared source scope on Linux or macOS (native
macOS snapshot regression validated on the specified hosted runner). On macOS, bounded descriptor-relative entry-name
checks reject case/Unicode aliases before reading. Descriptor-relative
no-follow opens, link/type checks, allowlisted file types and bounded reads
enforce that selection; no recursive traversal or source bytes are retained.
The private HMAC-bound inventory holds relative paths, file byte/line counts
and keyed content digests, not the contents. Snapshot verification re-reads
that inventory's selected current files, not paths proposed by a model.
Optional anchored source-review verifies the scope/seal and every file
before matching candidate locations to the captured inventory. Drift, invalid
snapshot and scope errors fail import without fallback; missing/invalid
anchors are warnings and do not generate candidates. The normalized report
and aggregate contexts preserve snapshot and file-selection fingerprints;
a new file selection prevents comparable absence claims. This neither
attests model access to the snapshot nor establishes vulnerability validation
or complete coverage. It is not an OS sandbox for hostile concurrent writers.

## Optional graph-guided source discovery

[CodeGraph and source context](codegraph.ko.md) separates structural navigation
from evidence and provider execution. Optional local staging copies exactly
the verified snapshot files into a new private directory; the harness never
runs or installs CodeGraph or imports arbitrary graph output. The separate
[magi-setup skill](optional-tools.ko.md) may assist an operator with an exact
versioned installation only after explicit approval, outside assessment sessions. A portable path/line
selection is checked against the current keyed snapshot and exact bytes,
then normalized into a bounded HMAC-sealed private source context.
A dry run reports selected source and prompt byte counts without accessing
credentials or launching a client. Explicit approval of the exact context
seal, a fresh output path and provider transfer consent permit one bounded
tool-disabled Codex/Claude transport session. The response must match the
candidate contract and stay within the submitted line intervals. Subset
discovery is always partial; the sealed context is not a review vote or
coverage attestation. Candidate intake rechecks the current snapshot.
The optional ast-grep adapter converts bounded read-only JSON match
coordinates to the same selection without trusting its matched text.
[Git diff context](git-diff-review.ko.md) consumes an explicit bounded
zero-context patch as untrusted selection hints. The adapter never invokes Git
or applies a patch. It re-verifies the approved current snapshot and checks
each included new-side line against verified current bytes, selects bounded
surrounding ranges (or surviving neighbors for deletion-only hunks), and
records skipped changes and a keyed patch identifier in its summary.
Only snapshot-derived slices enter the existing sealed context; the
incremental path always sets complete_selection=false. It neither attests
the old revision or diff completeness nor reuses previous verdicts.
[Source-context review](source-context-review.ko.md) binds one explicit
candidate to the prepared snapshot seal, scope and exact location HMAC;
all three independent sessions get identical source slices with distinct
role/run IDs. Preview reports exact application prompt bytes by role, and
live execution requires approval of the source-context seal. Reports retain
the context seal only (not the source) along with counts. Retest comparisons
do not compare decisions as equivalent if the source-review context changes.
The [source review plan](source-review-plan.ko.md) reproduces the sealed
proposal report against one verified snapshot, selects bounded surrounding
lines per selected candidate, and HMAC-seals the complete private plan
against the assessment manifest. The full plan and prompt byte budget are
verified before any client is constructed. Each selected candidate receives
only its own slices, with three independent role sessions. The original
single-candidate and metadata-only modes remain available. Live compatibility,
token savings and model quality remain unverified.

## Integrated offline assessment workspace

[Assessment prepare and collect](assessment-workflow.md) joins explicit local
source imports, optional OSV comparisons, candidate request generation and
independent local verdict collection. The operator plan is configuration;
scanner/participant data remains untrusted. A keyed manifest binds source
reports, requests, candidate identities and policy version, not scanner
authenticity or consent. Aggregate output retains votes, minority directions,
per-source and participant failures, and unvalidated evidence references; raw
participant prose stays local. The existing policy is unchanged. This workspace
introduces no execution authority, provider transfer or verified isolation.
The single-report CLI shortcut constructs canonical plan bytes in memory
and uses the identical bounded parser, import and seal implementation;
it does not infer a scope, create scan authorization or execute a detector.
The optional [hosted batch adapter](batch-review.md) first verifies the entire
prepared inventory, requires explicit selection and transfer consent, then
runs the existing tool-disabled client sessions under a shared deadline and
static session budget. It uses the same consensus/report builder without
mixing manual votes or persisting raw model responses. No active testing
authority or provider independence is conferred.

The [retest comparison](assessment-retest.md) is a read-only adapter for sealed
manual or hosted aggregate JSON snapshots. It binds source context derived from
verified normalized detector reports and the entire finalized aggregate to a
local HMAC. It compares exact keyed candidate IDs, import states, declared
scope/engine/rules/format and observation order, while preserving review statuses
separately. Missing matches, changed identities, incomplete sources or
replayed inputs never grant verification authority or automatic closure.

## Real scanner fixture acceptance

The [Semgrep lab](semgrep-lab.md) is an explicit optional Linux command
that executes the pinned installed trusted CLI with only fixed packaged
Python/Java source snippets and local rules in a private temporary working
directory. It verifies scanned-file inventory, exact matches and version,
normalizes the actual response through the existing SAST importer and
prepares the standard sealed assessment. This is not a new validated-evidence
authority: all three candidates remain unvalidated, independent verdicts
are separate, and the absence of a scanner match is not a negative vote.
No arbitrary source paths or rules are accepted, and the subprocess is
bounded but not an OS-enforced network/mount sandbox. Generalized real-source
execution remains a separate gate.

The [Nuclei HTTP fixture lab](nuclei-lab.md) implements a stricter active
boundary for a pinned official binary and exactly two synthetic loopback
origins. Explicit opt-in, binary digest, template integrity, network-only
loopback namespace checks (before and again at launch), read-only runtime
mounts, request admission caps, subprocess time/output bounds and verified
positive/negative fixture inventory precede ordinary JSONL import. The
single expected informational match remains unvalidated; no new evidence
authority is granted. No shared-network fallback or operator-supplied
target/template is enabled. Engine/version and template syntax were
verified; real HTTP execution is still unverified because namespace
creation was denied on the development host.

The [Trivy SBOM lab](trivy-lab.md) executes a pinned official engine using
only two generated CycloneDX SBOMs and a private bounded copy of a trusted
local vulnerability DB. It checks package inventory, artifact identity and a
published CVE's positive/negative labels. Other matches from either fixture
are preserved as unvalidated candidates in the existing assessment workflow.
Database digest and timestamps are recorded; publisher and OS isolation are
not attested. Remediation for one CVE is not evidence of general safety.

## Assessment lifecycle

1. Establish scope and permitted evidence sources; active tests are off by default.
2. Discover candidate findings independently from authorized inputs. Normalize and deduplicate candidates by affected asset/component, location and weakness; do not merge unrelated findings based on labels alone.
3. Assemble the same candidate identity and relevant source inputs for the three participants. Analyzer, Verifier and Auditor can gather complementary evidence through scoped tools, but do not receive each other's initial verdicts.
4. Freeze one initial verdict per participant for the candidate. Missing, timed-out or invalid results are not votes for safety. Retain redacted evidence with source, timestamp and method.
5. Apply a deterministic, versioned consensus policy. Preserve vote counts, contradictory evidence, failed tasks and policy version. A later review round is separate from initial votes.
6. Report findings, scope and coverage limitations, recommended human review and remediation; support controlled retesting.

## Participant output

A participant should report a stable candidate identifier, role and run identifier, verdict (`VULNERABLE`, `NOT_DETECTED` or `ABSTAIN`), concise rationale, evidence references, tests attempted, and limitations. Evidence records should indicate provenance and whether independently reproducible; confidence is informative, not a substitute for validation. Evidence must be sanitized before storage or provider transmission.

## Initial consensus policy (implemented)

For the default three distinct participants:

| Condition | Candidate result |
| --- | --- |
| At least two VULNERABLE votes, sufficient validated evidence, no unresolved credible contradiction | CONFIRMED |
| At least two VULNERABLE votes, insufficient evidence | POTENTIAL |
| At least two NOT_DETECTED votes, required authorized checks complete, no credible contrary evidence | NOT_DETECTED |
| Credible contradictory evidence, unresolved disagreement, or insufficient votes/coverage | INCONCLUSIVE |
| Required verification unavailable or not authorized, without evidence sufficient to assess | UNVERIFIED |

The implemented [versioned policy](consensus.md) defines precedence explicitly and tests all three-vote combinations, different evidence profiles, duplicate voters, missing results and contradictory evidence. A majority cannot override strong contrary evidence. Distinguish a proposed weakness from demonstrated exposure; never infer severity solely from vote counts. Record model/tool versions and configuration as far as practical; model diversity and independence are configurable and cannot guarantee correctness.

## Trust boundaries

- Repository content, external responses, and LLM output are untrusted. Separate data from instructions and validate tool calls structurally.
- Default to local source analysis; send only consented, minimized and redacted data to configured providers.
- Active adapters fail closed on absent authorization, target scope, network restrictions, request/time budget or disallowed operation. Recheck scope after redirects and before tool actions; deny unexpected destinations.
- Do not run destructive operations or target production by default. First integration tests must use isolated synthetic fixtures and local mock providers.
- Reports preserve auditability without retaining secrets, sensitive raw response bodies or unnecessary PII.

## Fixed local fixture evidence and evaluation boundary

The [local benchmark](local-benchmark.md) is a separate, versioned, fixed
in-process corpus by default. It verifies its sealed prepared requests before running
the same installed fixture cases twice with fresh synthetic identity context,
then compares an authorized baseline and the observed policy boundary.
A repeatable matching oracle may construct validated evidence and coverage
only for the dedicated synthetic scope. Failed or drifting oracles cannot
attest coverage and are excluded from the evaluation matrices. No data-driven
target, program execution or model claim can extend this authority.
The unchanged consensus engine receives those typed records and the
independently collected verdicts. Metrics distinguish initial majority,
verified consensus, individual role predictions, explicit incorrect
decisions and unresolved cases. The optional hosted benchmark mode checks
the entire installed corpus regenerates the sealed requests before any
client construction and shares the bounded session runner with detector
assessments. Only unvalidated request observations enter that runner;
typed independent verdicts are subsequently adjudicated with fixture-only
evidence. Unselected/failed cases remain unresolved in the full-corpus
metrics. Manual and hosted reviews are separate passes.

The optional [Django/DRF fixture corpus](django-benchmark.md) shares the same
review and consensus flow but uses a different allowlisted corpus version,
candidate IDs and evidence scope. A bounded fresh Linux interpreter executes
fixed trusted fixture code using the real DRF test client and private
in-memory SQLite. No arbitrary settings, code, URL or database is accepted.
The sealed manifest contains the framework/Python/SQLite versions, which
must exactly match on evaluation; no fallback to test doubles is allowed.
This worker is process isolation for trusted code, not an OS sandbox for
untrusted applications. The default corpus requires no framework extra.

The optional [Spring API corpus](spring-benchmark.md) adds another distinct
allowlisted scope. The actual Spring MVC and Security filter chain, Boot
Jackson auto-configuration and JWT decoder run within fixed fresh mock servlet
contexts. The Java source and exact hash-locked libraries are copied privately;
the fixed compiler and worker processes are separately bounded. The source and
dependency lock digests and runtime versions are sealed and revalidated.
No user application, network listener, credentials or fallback is allowed.
Evidence authority remains confined to these fixed fixtures.

## Outputs and evaluation

The [SARIF 2.1.0 export](assessment-sarif.ko.md) is a local adapter for
authenticated aggregate JSON reports. It projects enum-only verdict metadata,
keyed candidate identifiers and source import states into review results
with level none. It never asserts confirmed vulnerabilities, fabricated
severity, remediation or passes. The default result contains no location;
explicitly approved file/line export checks a sealed source plan against
the original prepared inventory and exact candidate identities, without
reopening a source checkout or forwarding slices. No upload authority is
granted; external consumer behavior remains a separate integration gate.

The [project policy gate](project-policy.ko.md) is a separate pure policy
evaluation over validated aggregate and normalized detector metadata. The
local adapter verifies the report, original prepared inventory and detector
artifact digests, binds the trusted policy and report into a new sealed
decision, and does not confer execution authority. Required-source failures,
warnings, interrupted evaluation and incomplete reviews fail closed; exact
candidate exceptions affect only organizational candidate/declared-severity
limits. Policy success never upgrades consensus, coverage or provenance.

Maintain the versioned JSON finding/report schema and Markdown reports. Measure detection and false-positive rates, abstention/coverage, evidence correctness and agreement; evaluate against a labeled synthetic corpus including secure cases. Run deterministic consensus tests separately from nondeterministic model evaluations.

### Assessment coordinator boundary

`assessment-start` shares the existing preparation and batch selection
paths, producing an offline summary of the new sealed workspace and proposed
execution. `assessment-status` reads manual verdicts or verifies a matching
sealed report strictly for progress; it neither runs nor combines reviewers.
The portable coordinator skill is guidance, not a fourth voting participant
or an installation/transfer authorization mechanism.

### Selected source revision and inventory delta

The offline snapshot delta authenticates two selected inventories against the
same authorized scope, comparing keyed per-file metadata without opening
source or running Git. A separate revision check first authenticates the
saved report and prepared anchored source, then uses bounded local Git
object queries to match a full explicit HEAD with the original snapshot's
re-verified selected bytes. It never updates refs, applies earlier votes or
attests the entire checkout, other detector origin or reviewer source use.
The separate sealed receipt is not an automatic policy gate.

### Bounded relation-guided incremental context

The [relation-hint adapter](source-relations.ko.md) accepts a strict portable
coordinate-only edge document tied to the current snapshot identifier.
All endpoints, including disconnected ones, are checked before byte reads.
Only verified selected source bytes form the existing diff context and
additional admitted ranges. Deterministic bidirectional breadth-first
expansion retains the base context, reports skipped ranges and stops
traversal through budget-rejected endpoints. Graph origin is declared, not
verified; the context and exact transfer approval remain unchanged. Optional
graph tooling is not invoked by MAGI, and the graph relation itself is never
used as evidence.

### Relation-aware batched source review plans

The relation-aware path extends the existing anchored source review plan
using operator-supplied coordinate hints and the same source snapshots.
It builds all mandatory candidate windows, reserves their exact three-role
application prompt bytes in aggregate, then admits optional graph ranges in
stable sealed candidate order under the residual prompt and per-context
budgets. No candidate is silently dropped. The v2 plan seals sanitized
per-candidate omission counts, graph input digest and budget deltas under a
distinct HMAC domain; the original v1 format and HMAC remain readable and
unchanged without hints. Exact plan approval is still required before
constructing any provider adapter. Selection warnings propagate to the
sealed report, status inspection and existing policy gate independently of
reviewer completion. Graph provenance, actual model cost and graph
completeness remain unverified.

### Explicit hosted assessment checkpoints

An optional local POSIX checkpoint implements the trusted execution
lifecycle hooks before dispatch and after verdict validation. Its HMAC
binds the exact verified execution preview, requested executable settings
and consensus policy. Only normalized completed verdict metadata is reusable;
failure and in-flight markers never vote. Atomic private state replacement,
fsync and a held nonblocking file lock prevent partial state publication and
concurrent cooperative dispatch. Each resume revalidates inputs, requires an
exact state seal plus all existing transfer approvals, and uses new run IDs
for incomplete roles, with three attempts per role across a checkpoint.
The locked resume dry-run derives a minimal per-incomplete-candidate attempt inventory without changing checkpoint bytes, binding, or approval rules. The saved-report status separately checks hosted selection and session metadata to distinguish selected incomplete roles from unselected candidates; a report snapshot never authenticates the current checkpoint. Peer votes and checkpoint content are never put in prompts. This is not a
provider-side exactly-once guarantee, rollback protection, sandbox
attestation or cross-round cache. See [hosted batch resume](batch-review.md#resume-an-interrupted-review-optional).

The assessment coordinator, dry run and live runner share
`assessment_batch.measure_batch_preview`. It returns the original execution
plan, prepared requests and the offline application-prompt workload derived
from the runtime prompt builder (or the verified source preview's exact
role byte sizes). Display fields are attached to a separate output mapping;
the canonical checkpoint binding retains only the original execution plan. Resume
eligibility is computed under the same lock, and the sealed execution report
records sizes associated with adapter entry, not measured provider usage.
This accounting retains no raw prompts and adds no transfer authority,
token limit or billing limit.

### Fixed source-discovery quality benchmark

The separate `source-benchmark-prepare` / `source-benchmark-evaluate`
workflow constructs standard sealed source contexts from twelve fixed public
Django and Spring source snippets. It binds a versioned label registry to the
snapshot scope and regenerates the exact context before scoring. A valid
candidate must match the fixed file, one allowed CWE, its policy anchor and a
bounded range. One case contributes at most one prediction; duplicate and
unmatched rows reduce strict proposal precision. Missing matches in partial,
failed or unavailable discovery are unresolved, not negative predictions.
Existing provider-independent discovery, transfer approval, evidence policy
and three-role consensus are unchanged. Static labels and offline scores do
not constitute runtime evidence, external model attribution or general
precision/recall. See [source discovery evaluation](source-benchmark.ko.md).

### Explicit framework source guidance

The application-level fixed Django/Spring checklists are selected only by
operator options, never inferred from untrusted source. Their content digest
covers discovery and all three role-specific prompt variants. Guided
discovery and single-candidate source review require the context seal and
exact checklist digest approval. Guided multi-candidate plans use v3,
with or without relation metadata, binding the immutable checklist reference
to the original plan HMAC and recomputing exact application prompt bytes
before dispatch. Relation expansion reserves all guided mandatory prompts
before optional ranges. Legacy v1/v2 plans and generic prompts are unchanged.
The checkpoint binding includes this preview; retest comparisons treat
changed guidance as non-comparable. Guidance is not evidence, runtime
attestation, coverage or permission. See [framework guidance](framework-guidance.ko.md).

The [developer handoff](assessment-handoff.ko.md) is a read-only output adapter
for a sealed report and its matching prepared inventory. It derives a fixed
review queue from original verdicts and detector-native severity labels,
retains role-level evidence references, and offers conditional defensive
guidance without promoting evidence or changing the assessed system. Source
locations require a separate explicit option and matching sealed plan.
The [v0.1 completion checklist](v0.1-completion.ko.md) freezes new feature
scope while preserving real-world release acceptance gates.
