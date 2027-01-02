# MAGI-Sec

**Evidence-based security verification through independent multi-agent consensus.**

[한국어](README.ko.md) · [Architecture](docs/architecture.md) · [Roadmap](docs/roadmap.md) · [Requirements](docs/requirements.md) · [v0.1 completion criteria](docs/v0.1-completion.ko.md) · [Offline release validation (Korean)](docs/release-validation.ko.md) · [Contributing](CONTRIBUTING.md)

MAGI-Sec aims to help developers and security teams identify, evaluate, and verify security findings by combining three independent perspectives. Instead of treating an AI-generated claim as a confirmed vulnerability, it combines independent judgments, verifiable evidence, and a reproducible consensus policy.

> **Development status:** Deterministic consensus core, portable review skill, offline verdict collector, experimental isolated CLI adapters and offline Nuclei, Semgrep, Trivy, Gitleaks and Checkov detector importers implemented (including Trivy config). [Manual review quickstart](docs/manual-review.md) · [Consensus policy](docs/consensus.md). Offline OSV advisory comparison for Trivy candidates, a sealed multi-source assessment workspace with opt-in bounded hosted batch review and sealed retest comparison are implemented. The fixed Semgrep CE and Trivy SBOM synthetic execution labs and constrained Nuclei HTTP fixture launcher are implemented; real isolated Nuclei execution remains unverified. Live hosted client verification, authoritative CVE applicability and constrained active scanner execution remain release gates. See [automated review](docs/automated-review.md) for the experimental Linux runner and [multi-detector evidence import](docs/scanner-import.md) for the offline detector workflow.

## The MAGI approach

The default design has three independently isolated participants evaluating the same finding:

| Participant | Perspective |
| --- | --- |
| MAGI-01 — Analyzer | Source code, configuration and potential security weaknesses |
| MAGI-02 — Verifier | Authorized, bounded tests and reproducible evidence |
| MAGI-03 — Auditor | Independent review, false positives, impact and evidence quality |

```mermaid
flowchart TD
    S["Authorized assessment scope"] --> O["MAGI orchestration"]
    O --> A["MAGI-01: Analyzer"]
    O --> V["MAGI-02: Verifier"]
    O --> U["MAGI-03: Auditor"]
    A --> C["Evidence-aware consensus"]
    V --> C
    U --> C
    C --> R["Report and suggested remediation"]
```

Each participant submits an independent verdict before seeing the others' initial judgments. The consensus engine retains minority opinions and requires evidence for confirmation. A simple 2-of-3 majority is a starting rule, not proof of correctness. Credible contradictory evidence triggers additional review rather than being outvoted.

## Planned capabilities

- First-class Codex and Claude Code support: portable skills and optional real client adapters; three independent participants may use either client or a mix.
- Reusable security assessment skills based on the [Agent Skills](https://agentskills.io/) format.
- Evidence-aware verdicts, minority opinions, and reproducible assessment records.
- Read-only source review by default; active testing only under explicit authorization and scope controls.
- API, authentication and authorization, and file-handling security verification.
- Optional ProjectDiscovery Nuclei integration for published CVE checks and evidence ingestion; scanner matches require validation. Unknown weaknesses remain candidates, not guaranteed zero-day discovery.
- Practical installable CLI, reproducible reports, documented failure states and real-client/scanner acceptance tests.
- Evaluation against synthetic, intentionally vulnerable and secure fixtures.
- Versioned rules, machine-readable and human-readable reports.

The security methodology will reference [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/), [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/), [OWASP API Security](https://owasp.org/www-project-api-security/) and [CWE](https://cwe.mitre.org/), with versioned references where applicable.

## Repository layout

| Path | Purpose |
| --- | --- |
| `src/magi_sec/` | Python package foundation; implemented consensus domain; future orchestration, providers and testing policy |
| `skills/` | Canonical portable review skill |
| `docs/` | Architecture, development roadmap and decisions |
| `tests/` | Automated tests and future controlled evaluation fixtures |
| `.github/` | CI and contribution templates |

## Development setup

Python 3.12+ is required. The small core depends on `packaging`; the optional Django lab requires additional dependencies.

```bash
git clone https://github.com/MiSo-13/MAGI-Sec.git
cd MAGI-Sec
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
```

On Windows PowerShell, activate the environment with `.venv\\Scripts\\Activate.ps1`.

These steps install the library and CLI and run regression tests. Try the [manual review quickstart](docs/manual-review.md) to install the shared skill or collect three local verdicts. No scanner or provider API configuration is required for this workflow. For the optional hosted execution mode, see [automated review](docs/automated-review.md). Run `magi-sec doctor --client codex --check-hosted-config` (or select `claude`) for offline capability diagnostics and an optional selected-provider credential-presence check. This does not authenticate or invoke a model.

## Start a review with Codex or Claude

The installed MAGI-Sec package includes all four canonical skills. From any working
directory, copy them into an approved project (choose `codex`, `claude`, or `both`):

```bash
magi-sec install-skill --project /path/to/project --client codex --skill all
```

No separate checkout is needed for this copy step if the trusted package is
already installed. To build an installable wheel from a trusted source checkout,
use `python -m pip wheel --no-deps --wheel-dir dist .`; install the resulting
wheel in a virtual environment. Use `magi-sec --version` to inspect the installed
distribution. An explicit `--checkout /path/to/trusted/MAGI-Sec` still selects
checkout skills rather than the bundled files. Conflicting existing skills are
not overwritten. No external tools or clients are installed by this command.
There is no published PyPI release yet.

Ask your client to use **magi-assess** in Light, Deep, or a trusted custom
profile. With an existing authorized detector plan and a locally supplied
`MAGI_EVIDENCE_HMAC_KEY`, you can also work without any AI client:

```bash
magi-sec assessment-start --plan /private/plan.json --output-dir /private/round-01 --mode light
magi-sec assessment-status --run-dir /private/round-01
```

Start prepares a new sealed workspace and previews selection; status identifies
incomplete roles in the workspace or a matching sealed report (`--report`).
Neither runs scanners, installs tools, nor starts provider sessions. Use
`assessment-run --dry-run` for adjustments and obtain separate permission
before a live provider run. See the [coordinator guide (Korean)](docs/assessment-coordinator.ko.md)
and [integrated workflow](docs/assessment-workflow.md).

## Integrated security assessment

For a read-only AI discovery pass in an authorized project, install the separate
`magi-discover` skill with `install-skill --skill magi-discover`, then import its
strict candidate JSON with `assessment-prepare --tool source-review`. Proposals
are unvalidated observations, never participant votes. Each candidate is
reviewed in three separate sessions using the existing review skill. The
discovery skill does not launch clients or enforce a sandbox. For optional
source-location anchoring on Linux, use the [private source snapshot workflow
(Korean)](docs/source-snapshot.ko.md): explicit file inventory, current-byte
verification and bounded candidate positions. See the
[source discovery guide (Korean)](docs/source-discovery.ko.md).

**Optional graph-guided context:** [CodeGraph integration (Korean)](docs/codegraph.ko.md)
uses a private copy of only explicitly approved snapshot files
(`source-graph-stage`). Select precise ranges with `source-context` (manual, graph-guided, or optional ast-grep JSON),
preview the actual prompt size, and optionally run one tool-disabled
Codex or Claude discovery session with `source-discover-run`. CodeGraph is
not required or accessible to the isolated hosted session. Optional tools
can be installed in a separate setup session only after explicit approval
of the exact versioned installation plan. Fewer source bytes can reduce prompt size; MAGI token/cost savings
and live client compatibility have not yet been measured. Discovery remains separate from independent three-role review. For one
snapshot-anchored source candidate, [approved source review](docs/source-context-review.ko.md)
can supply identical sealed code slices to all three independent sessions
after explicit approval; the default remains metadata-only. [Optional
ast-grep structural search](docs/codegraph.ko.md#선택-구문-기반-탐색-ast-grep)
extracts coordinates without executing third-party tools inside MAGI.

**Incremental Git discovery:** [Git diff context (Korean)](docs/git-diff-review.ko.md)
uses `source-context --git-diff` with an operator-provided zero-context patch
and the approved current snapshot. It checks new-side line bytes and selects
only changed lines plus bounded surrounding context without running Git,
applying a patch or transmitting removed text. Skipped changes are counted
and discovery always remains partial. Actual model token/cost savings
are not yet measured.

**Multiple source candidates:** [Source review plans (Korean)](docs/source-review-plan.ko.md)
automatically select bounded surrounding lines for each previously anchored
candidate, seal a private batch plan, and preview total application prompt
bytes. Explicit approval permits independent source-bound batch reviews.
[Optional tool setup (Korean)](docs/optional-tools.ko.md) describes the
portable `magi-setup` skill and consent-first version-pinned setup workflow.

Start with one existing authorized detector report using `assessment-prepare --tool …`, without writing plan JSON. The same sealed workflow supports all six scanner types and AI-proposed source candidates. See the [single-report example](docs/assessment-workflow.md#prepare-a-single-report-without-a-plan-file) and [project quickstart (Korean)](docs/project-quickstart.ko.md).

Prepare multiple authorized scanner files and optional OSV comparisons in a single assessment plan. Generate per-candidate requests, collect independent local verdict files, and produce consolidated JSON or Markdown reports. Preparation and manual collection are offline. Optionally use `assessment-run` to preview and run selected candidates through the experimental isolated Codex/Claude adapters, with explicit transfer consent, session/time budgets and a consolidated report. See the [offline workflow](docs/assessment-workflow.md) and [hosted batch guide](docs/batch-review.md). Actual hosted compatibility is not yet verified. Optional [framework guidance (Korean)](docs/framework-guidance.ko.md) adds explicitly selected Spring or Django checklists to source discovery and independent source reviews, with sealed guidance references and exact prompt-byte accounting. Optional [source discovery quality benchmark](docs/source-benchmark.ko.md) scores proposals against twelve fixed public Spring/Django authentication, object-authorization and download-cache policy labels offline, independently of three-role adjudication. It does not measure real provider accuracy until explicitly evaluated with actual outputs. Optional [local checkpoints](docs/batch-review.md#resume-an-interrupted-review-optional) preserve completed independent votes and resume only eligible unfinished roles after exact state approval. Resume dry-run shows the upper bound on new adapter attempts and per-role recovery details. Saved report status separates selected failures from unselected coverage; it is not a current checkpoint inspection.

## Choose review effort: Light or Deep

Both individual developers and security teams can choose the review workload.
After preparing an authorized assessment, preview without invoking providers:

```bash
magi-sec assessment-run --run-dir runs/synthetic-assessment --mode light --client codex --dry-run
magi-sec assessment-run --run-dir runs/synthetic-assessment --mode deep --client claude --dry-run
```

Light prioritizes up to three candidates (nine sessions, four-minute batch
budget); Deep selects all prepared candidates within its default 96-session,
30-minute budget. Both retain all three independent roles per selected
candidate. Explicit selection and budgets override presets; source-context
and discovery commands offer matching presets. Unselected candidates remain
unreviewed rather than passing. These are workload defaults, not billing
limits, coverage or verified safety. Organizational policy is optional.
See the [review modes guide (Korean)](docs/review-modes.ko.md).

The offline preview's `prompt_workload` shows exact application prompt bytes
by client, oversized roles and, on checkpoint resume, the eligible workload.
Compare Light, Deep and custom profiles before granting transfer consent;
these numbers are not measured provider tokens or billing.

### Save a custom review profile

```bash
magi-sec profile-init --mode light --profile-id my-backend --output my-review.json
magi-sec assessment-run --run-dir runs/synthetic-assessment --profile my-review.json --dry-run
```

Edit the generated JSON to save the base mode, selection strategy, review and
source budgets, default/per-role Codex or Claude configuration, and optional
model identifiers. An explicit CLI option takes precedence. Profiles are
never implicitly loaded and cannot grant execution or transfer authority.
See the [custom review profile guide (Korean)](docs/custom-profile.ko.md).

## Local security-policy benchmark

Use `benchmark-prepare` and `benchmark-evaluate` to execute the fixed in-process
API-policy corpus and score independent review verdicts. Six policy-violating
cases and six policy-satisfying controls exercise principal, account status,
ownership, tenant, administrator and download-cache boundaries. It compares
initial majority and evidence-aware consensus using separately counted
unresolved decisions, precision, recall and decision coverage. No network,
real credentials or external providers are used by these commands.
Optionally use `benchmark-run` to preview and run the full or selected fixed
corpus through bounded, opt-in Codex/Claude sessions; reports include per-role
metrics as well as initial majority and evidence-aware consensus. See the
[local benchmark guide](docs/local-benchmark.md). For actual Django/DRF
framework execution (still synthetic fixtures, not a deployed application),
install the optional extra on Linux:

```bash
python -m pip install '.[django-lab]'
magi-sec benchmark-prepare --corpus django --output-dir runs/django-benchmark --round-id round-01
magi-sec benchmark-evaluate --run-dir runs/django-benchmark --format markdown
```

See the [Django benchmark guide](docs/django-benchmark.md) for setup, the
shared HMAC key and hosted preview. The optional [Spring API benchmark](docs/spring-benchmark.md)
uses real Spring Boot configuration, MVC and Spring Security JWT handling on
12 fixed in-process policy fixtures. It requires a trusted Java installation
and separately prepared, hash-locked libraries. No server or user application
is started. Actual AI accuracy and production coverage remain unverified.

## Incremental source review and revision checks

`source-snapshot-compare` compares two authenticated selected-source
inventories and optionally writes a private path list for the next review.
`assessment-revision-check` checks an anchored source-review report against
its original snapshot and selected file bytes at an explicitly supplied local
Git HEAD. Neither reuses previous votes or certifies the entire checkout.
See the [revision and snapshot comparison guide (Korean)](docs/assessment-revision.ko.md).

### Optional relationship-guided incremental context

`source-context --git-diff ... --relations ... --mode light` combines
verified changed-line context with bounded caller/callee, import and
reference coordinate hints from operator-approved CodeGraph or manual
navigation. Deep permits wider expansion; explicit overrides and the
existing source budget remain available. No tool installation, native graph
invocation or provider transfer occurs. See the
[relationship-guided incremental review guide (Korean)](docs/source-relations.ko.md).

For batched independent reviews, `source-review-plan --relations ...`
builds separate candidate contexts, reserves every selected candidate's
three-role base prompts before adding optional ranges, and seals relation
omission warnings in the plan and report. See
[batched source review](docs/source-review-plan.ko.md).

## Compare assessment rounds

Save each JSON result from `assessment-collect` or authorized `assessment-run`.
Use a stable assessment ID, unchanged approved scope/source IDs and the same
private HMAC key; use a new round ID with fresh authorized scanner results.

```bash
magi-sec assessment-compare --baseline runs/baseline.json \
  --current runs/current.json --format markdown
```

The comparison identifies newly observed, persistent and non-reobserved
candidates, flags incompatible or incomplete inputs, and preserves changes
in independent-review outcomes. A disappeared match is not a verified fix.
See the [retest guide and complete example](docs/assessment-retest.md).

## Export security review candidates as SARIF

```bash
magi-sec assessment-sarif --report runs/assessment-report.json \
  --output runs/assessment-report.sarif
```

Convert a sealed assessment JSON report to a new private SARIF 2.1.0 file
using the same evidence key. All candidates remain human-review results,
not confirmed vulnerabilities; no scanner, AI client or upload is invoked.
Paths are omitted by default. Explicit location export requires the matching
prepared assessment and a sealed source review plan. GitHub annotation
and ingestion behavior remain unverified.
See the [SARIF export guide (Korean)](docs/assessment-sarif.ko.md).

Use the offline `assessment-handoff --report ... --run-dir ... --output ... --format markdown` command to produce a prioritized developer review queue with role evidence references, incomplete roles and conditional remediation guidance. It does not confirm vulnerabilities or execute fixes. [Developer handoff guide (Korean)](docs/assessment-handoff.ko.md). The [v0.1 feature baseline](docs/v0.1-completion.ko.md) freezes new feature development after merge; actual acceptance and release decisions remain pending.

## Apply a project security policy

After collecting a sealed assessment, use the original prepared bundle and
an independently managed policy file to decide whether a review/deployment
gate's declared conditions are satisfied.

```bash
magi-sec assessment-policy --report runs/assessment-report.json \
  --run-dir runs/assessment --policy examples/project-policy.json \
  --output runs/policy-result.json
```

Require specific detector sources, scope and optional version/freshness pins,
set unresolved-candidate limits and tool-native severity rules, and record
exact, expiring candidate exceptions. Missing or incomplete evidence/reviews
block the gate even with exceptions. Exit 0 means **policy met**, not secure;
3 means blocked and 2 means invalid input. No execution, uploads or new CI jobs.
See the [project policy guide (Korean)](docs/project-policy.ko.md).

## Import existing security scanner results

The shared `magi-sec scan-import` command imports Nuclei (DAST), Semgrep
Code (SAST), Trivy vulnerability (SCA), Gitleaks (secret discovery), and Trivy config/Checkov (IaC) result files into one versioned
report contract. It preserves detector provenance, scope and unvalidated
candidate observations, and optionally batches review requests without
launching scans or models. See the [multi-detector quickstart](docs/scanner-import.md).
The original [Nuclei import](docs/nuclei-import.md) remains compatible. The [Gitleaks import](docs/gitleaks-import.md) accepts directory and Git-history JSON, without exporting secret values or raw report hashes. [IaC import](docs/iac-import.md) compares authorized source-configuration scanner observations with the same review contract, without exporting raw configuration.

## Real Semgrep scanner acceptance lab

On Linux, optionally install the pinned Semgrep CE CLI and run the fixed
Python/Java syntax fixtures through MAGI's normal sealed assessment flow.
The lab checks three expected matches and three nonmatches, then prepares
three unvalidated candidate requests. It does not scan the caller's project
or execute the snippets. See the [real scanner lab](docs/semgrep-lab.md) for
installation, commands, execution boundaries and optional tests. The [Nuclei HTTP lab](docs/nuclei-lab.md) adds an opt-in isolated launcher
for the pinned official engine and fixed benign loopback fixtures. Its
network namespace preflight is fail-closed; actual isolated execution
and actual model validation remain unverified.

## Real Trivy SBOM acceptance lab

The optional [Trivy SBOM lab](docs/trivy-lab.md) uses a pinned official engine
and a caller-provided recent vulnerability DB to compare two built-in CycloneDX
fixtures for a particular CVE. All reported matches are retained as unvalidated
review candidates; no caller project, container image or live system is scanned.
Both advisory labels passed the real-engine gate. No DB download or scanner
installation is added to default CI.

## Responsible use

Use MAGI-Sec only on systems you own or have explicit permission to assess. AI judgments are not a substitute for verified evidence or qualified review; a finding not detected is not a guarantee of security. See [SECURITY.md](SECURITY.md) for reporting and assessment boundaries.

## Offline advisory comparison

Compare existing Trivy dependency findings with supplied OSV records using `magi-sec advisory-check`. PyPI version ranges and exact Maven version-list matches are supported; all results remain unvalidated observations. No external calls are made. [Quickstart and limitations](docs/advisory-check.md).

## Contributing and license

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md).

Licensed under [Apache License 2.0](LICENSE).
