# Product requirements and release acceptance criteria

These requirements refine the foundation architecture. They are design and release commitments, not statements of implemented functionality.

## R1 — First-class Codex and Claude Code support

Support both consumption of MAGI-Sec by a coding agent and real execution by the MAGI orchestrator. A shared skill alone is not a three-participant harness.

- Maintain platform-neutral skills in `skills/<name>/SKILL.md` (Agent Skills specification). Use shared instructions and optional versioned resources; do not make provider-specific frontmatter mandatory.
- Provide a documented, idempotent project-local installation path for Codex (`.agents/skills/`) and Claude Code (`.claude/skills/`), preserving existing user skills and reporting conflicts. Verify both installation and invocation; no mandatory global changes or API key collection.
- Maintain shared development conventions in AGENTS.md and a thin CLAUDE.md entry point. Agent-specific setup lives in adapters or installation metadata.
- Provide real, independently launched participant sessions using each supported client through an optional, version-checked adapter. Initially prefer the installed local CLI/authentication mechanism when permitted; optional API adapters later. Users must be able to select three instances of Codex, three of Claude Code, or a mixed combination. A single client does not require installation or credentials for the other. Document actual authentication requirements and potential provider usage costs.
- Normalize client output into a versioned verdict contract. Timeouts, unavailable clients, authentication failures, cancellations, malformed responses and abstentions are explicit states, never fabricated votes. Initial verdicts are sealed; sessions cannot inherit each other's judgments, artifacts or history. Shared evidence is attributed and correlated rather than counted as independent proof.
- Use structured process arguments and a restricted, per-run workspace; no shell interpolation, approval bypass, uncontrolled tool access or silent external source transfer. Active assessment authority belongs to MAGI's execution policy, not the model prompt.
- Release gate: on clean authorized environments with documented client versions, run the same benign fixture with each client independently, then a mixed configuration. Check skill discovery, schema-valid output, process failure behavior and auditable isolation. Record the environment and outcomes; mock tests do not establish real client compatibility.

Official references: [Codex skills and installation](https://developers.openai.com/api/reference/cli), [OpenAI skills](https://developers.openai.com/plugins/concepts/skills), [Claude Code skills](https://code.claude.com/docs/en/skills), [Claude Code CLI](https://code.claude.com/docs/en/cli-reference).

## R2 — Nuclei and recent vulnerability verification

Integrate ProjectDiscovery Nuclei as one optional detector/evidence adapter, not as the consensus engine or sole source of truth. Support complementary SAST and SCA (Semgrep and Trivy), later secret/IaC/SBOM adapters, through a tool-neutral versioned evidence contract. Preserve scanner-specific provenance and never merge unrelated matches solely by CVE/CWE. Real-tool integration gates apply to each advertised detector. Separate advisory metadata, applicability, detector matches and validated findings.

1. **Offline import first:** ingest versioned Nuclei JSONL results from an authorized scan, with schema/size limits, sanitization, provenance and deterministic deduplication. Record template ID, engine/template versions, normalized asset and relevant CVE/CWE references when available; distinguish a scanner match from a confirmed vulnerability. A report is untrusted input and is not executable.
2. **Known CVE assessment:** compare affected component/version/configuration with published CVE/advisory data (e.g., vendor advisories, CVE records, NVD and CISA KEV where relevant). Record retrieval date and provenance. Use compatible, reviewed official templates when available. Missing or stale template coverage is UNVERIFIED, not NOT_DETECTED. A version match alone is not proof.
3. **Controlled live integration:** optional, separately authorized local launcher; only explicit allowlisted targets and selected template set, pinned engine/catalog revision and recorded template integrity. Review template behaviors even when signed. Restrict protocols and egress, enforce request/time budgets and scope at the execution boundary, disable unapproved redirects, external callbacks/OAST, code execution and unreviewed templates by default. Do not use automatic template updates mid-assessment. If constraints cannot be enforced, do not run. No user-provided arbitrary scanner flags, shell command composition, unattended exploit checks or broad network scans.
4. **Potential unknown weaknesses:** code/configuration review and controlled local synthetic regression tests may identify a previously unrecognized weakness, recorded as a candidate with CWE or an internal identifier, not a fabricated CVE. Nuclei can validate a specific approved detection condition when a safe template exists; it cannot guarantee zero-day discovery. Any proposed custom template is review-only until human review, integrity validation and controlled fixture tests pass. Do not automatically create or distribute exploit templates or run checks on third-party targets.

Release gate: demonstrate real Nuclei execution against a local fixture with a reviewed benign template; test offline parsing, known positive and negative cases, duplicate results, malformed records, missing executable/template, stale coverage, timeouts, denied scope, evidence redaction and result normalization. No active network targets or external credentials in the default CI. Report engine/catalog version and skipped checks. The optional live adapter is not required for source-review-only mode.

Official references: [Nuclei templates](https://docs.projectdiscovery.io/templates/introduction), [template signing](https://docs.projectdiscovery.io/templates/reference/template-signing), [CVE](https://www.cve.org/), [NVD](https://nvd.nist.gov/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

## R3 — Real-world utility and quality

Design for daily developer/security-team workflows, not a toy demo. Favor fewer working, documented capabilities over broad placeholder modules or false claims of compatibility.

- Serve individual developers as well as enterprise teams: allow selectable
  review effort, a small authorized initial workload, explicit budget overrides,
  reusable operator-managed review profiles and optional organizational policies. Do not weaken the three-role consensus,
  scope or approval requirements for faster reviews; report skipped candidates.
- Deliver a repeatable path from a clean installation through configuration, bounded assessment, independent judgments, consensus, report and retest. Provide local examples with no paid service required for deterministic tests. Require actual adapters and verified end-to-end examples before claiming support.
- Provide a stable CLI and configuration/report schema, validation, descriptive errors, documented exit codes, versioning, local Markdown and JSON reports, optional CI integration and later SARIF.
- Support stack-agnostic review initially, with documented, evaluated examples for realistic Java/Spring and Python/Django API authentication/authorization and file-handling patterns. Use only synthetic datasets and authorized development environments.
- Evaluate precision, recall, false positive counts, abstention, coverage and evidence correctness on labeled vulnerable AND secure fixtures, broken/missing tools, provider errors and repeat runs. Publish the evaluation procedure, sample size and actual results; do not set unsupported performance promises. Separate deterministic core regression tests, scanner integration tests and optional real-model evaluations.
- Preserve traceability: candidate/evidence IDs, model/tool/version/configuration provenance, consensus policy version, minority opinions and scope/coverage. Provide safe defaults, cancellation/timeouts, bounded parallelism, dependency and secret hygiene and reproducible builds.
- Packaging and docs: versioned releases, clean installation docs (Linux first; Windows/macOS native offline and WSL2/ChromeOS Linux workflow compatibility targets, verified separately before claiming support; WSL2 is not required for the native Windows offline workflow), practical examples, clear prerequisites and troubleshooting, security reporting, license documentation and contributor instructions. No hardcoded tokens or mandatory external service. Keep runtime dependency list small and review dependency changes.
- Release readiness: automated core, failure and policy tests pass; run real-client and Nuclei gates above; report limitations; review security boundaries and installation documentation. Do not claim production readiness or guaranteed detection based only on mocks or a passing smoke test.

Adoption is an outcome, not a claim: prioritize ease of installation, useful results, low setup friction, actionable findings and maintainability; collect feedback through GitHub issues and releases.

### Operator workflow

- Provide a shared offline entry point for authorized detector inputs
  and an execution preview, defaulting to Light when no profile is selected.
- Inspect incomplete candidate roles and source warnings without invoking
  any provider, scanning or silently merging separate review reports.
- Offer the same coordinator skill for Codex and Claude explicitly,
  preserving the three independent reviewers and existing consent boundaries.
