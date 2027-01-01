# Development roadmap

> **v0.1 scope freeze:** The [first-version completion and release checklist](v0.1-completion.ko.md) defines the final feature baseline. After it is merged, work is limited to acceptance testing and necessary corrections until the maintainer explicitly reopens feature scope. Future extensions in the historical roadmap below are not additional v0.1 implementation requirements.

This is a proposed sequence, not a release commitment.

| Stage | Deliverables | Exit gate |
| --- | --- | --- |
| 0 — Foundation | Public documentation, policies, package skeleton, CI and contribution workflow | Repository checks pass; maintainers review the architecture |
| 1 — Consensus core (implemented; merged, remote CI not verified) | Typed candidate/evidence/assessment models, deterministic 3-participant policy, complete vote and evidence unit tests | All consensus cases pass; no AI provider or live target required |
| 2 — Orchestration and skills (2A, experimental 2B adapters implemented; live gate pending) | Offline collector and canonical skill/installer (2A); independent participant execution and real-client verification (2B); canonical skills, Codex and Claude Code installation paths, real client adapters and mock provider, bounded local inputs and report contract | Synthetic isolated run; real Codex-only, Claude-only and mixed compatibility checks documented |
| 3 — Verification harness (3A–3N offline detector/advisory, experimental hosted assessment, local/Django/Spring fixtures, real Semgrep fixture gate, constrained Nuclei and real Trivy SBOM labs implemented; live gates pending) | Exact HTTP(S) origin import scope, pseudonymized Nuclei JSONL import and candidate batch export (3A); provider-neutral Semgrep/Trivy/Nuclei import (3B); offline OSV advisory version comparison (3C), metadata-only Gitleaks import (3D), Trivy config/Checkov IaC import (3E), sealed multi-source offline assessment/collection (3F), bounded opt-in batch client execution (3G), fixed in-process API-policy evidence and labeled benchmark (3H), bounded hosted benchmark integration and per-role metrics (3I), authoritative advisory applicability and additional constrained real scanner integrations (pending), opt-in real Django/DRF API/auth/ORM/file fixture corpus (3J), real Semgrep CE fixed Python/Java fixture scanner-to-assessment gate (3K), pinned loopback-only Nuclei lab with fail-closed network preflight (3L; real HTTP execution pending), real Trivy synthetic SBOM/dependency advisory gate (3M), real Spring Security/MockMvc JWT and fixed API policy corpus (3N), additional framework fixtures (pending) | Scope, redaction, budget and failure tests pass; local benign Nuclei positive/negative integration verified |
| 4 — Practical CLI and evaluation (4A sealed retest, 4B single-report preparation, 4C AI source proposal intake and 4D source snapshot anchoring, 4E minimized graph-guided discovery and 4F source-bound independent reviews, 4G bounded source-context batch plans and 4H incremental Git diff context, 4I project policy gates and 4J workload presets and 4K reusable review profiles implemented; release gates pending) | Sealed manual/hosted assessment snapshot comparison and source-aware candidate history (4A); direct single-report preparation and real-project operator quickstart (4B); separate AI discovery skill and scope-checked proposal intake (4C); private bounded source snapshots and candidate-location checks (4D); optional graph staging, sealed source selection and opt-in discovery (4E); anchored single-candidate source-context review and optional ast-grep selection (4F); automatic per-candidate context plans, total byte budget and consent-first optional setup skill (4G); bounded Git patch selection against a verified current source snapshot, partial-only discovery and explicit skip counts (4H); strict local project policy evaluation and expiring candidate exceptions (4I); personal/team Light and Deep review effort presets and bounded triage (4J); explicit reusable custom profiles with bounded budgets, provider preferences and fingerprinted execution metadata (4K); clean installation, stable CLI/configuration, JSON/Markdown outputs, optional additional providers, larger evaluation corpus | End-to-end workflow, real client and detector release gates; reproducible evaluation with coverage and false positives reported |
| 5 — Ecosystem (local SARIF export implemented; external integration pending) | Packaging, integration guidance, local metadata-only and explicit sealed-plan SARIF 2.1.0 export, external consumer acceptance/CI support, optional MCP adapter, extension author docs | Release-readiness and security review |

See the [product requirements and release acceptance criteria](requirements.md). The pure [consensus core](consensus.md) is implemented with local deterministic regression tests; remote CI verification remains separate. Stage 2A introduces the [manual review workflow](manual-review.md). Stage 2B introduces [experimental isolated CLI adapters](automated-review.md). Real authorized client inference and skill invocation checks remain required before asserting interoperability. The initial three roles, status semantics and evidence rules are described in [architecture](architecture.md). Revisit changes to consensus or execution authority before implementation.

For enterprise use, prioritize the [multi-detector workflow](scanner-import.md),
[offline OSV comparison](advisory-check.md), authoritative CVE applicability, real client/scanner acceptance on approved secure
and vulnerable fixtures, auditable execution budgets and retest/reporting.
Do not advertise production readiness until these gates are demonstrably met.

Following [integrated offline assessment preparation and collection](assessment-workflow.md), [bounded hosted batch execution](batch-review.md) and [fixed local benchmark with optional hosted reviewer integration](local-benchmark.md), prioritize additional real authorized framework/scanner/client acceptance and larger evaluated corpora. The [Semgrep acceptance lab](semgrep-lab.md) is the first real scanner-to-assessment integration; generalized source execution and the real [constrained Nuclei HTTP gate](nuclei-lab.md) remain open. The Nuclei launcher is implemented; the current development host denies the isolation preflight and no active scan was attempted. The current verified evidence authority is limited to the built-in local, [Django/DRF](django-benchmark.md) and [Spring](spring-benchmark.md) synthetic fixture scopes. The [Trivy SBOM lab](trivy-lab.md) has passed the real engine gate for two specific advisory fixtures. Planned complementary integrations include broader SBOM coverage and authoritative OSV/vendor advisory applicability, Docker Compose and controlled API/auth verification. Add real execution
and secure/vulnerable fixtures before claiming support; the core remains tool-neutral.

The [assessment history/retest workflow](assessment-retest.md) compares sealed
manual and hosted reports without invoking a scanner or model. No observation
absence is automatically a verified fix. Prioritize a real Codex-only,
Claude-only and mixed workflow gate on authorized fixtures, while improving the practical workflow. The [project quickstart](project-quickstart.ko.md)
and direct single-report CLI reduce configuration steps without widening
assessment authority. The [local SARIF export](assessment-sarif.ko.md) supplies structured review
results without upload; consumer compatibility and real execution acceptance
remain open.

The [AI source discovery workflow](source-discovery.ko.md) connects a
separate authorized Codex/Claude discovery session to scope-checked candidate
intake and independent three-role review. The manual discovery bridge and bounded optional runner do not establish model compatibility.
The [private source snapshot workflow](source-snapshot.ko.md) implements
explicit bounded file selection and current-byte/location verification before
anchored imports. The [graph-guided discovery workflow](codegraph.ko.md)
implements optional private graph staging, selected-source sealing, byte-size
preview and a bounded opt-in discovery runner. The [source-context review](source-context-review.ko.md)
adds one anchored candidate's source selection to three independent sessions.
[Source review plans](source-review-plan.ko.md) extend the same approach
to multiple candidates from one anchored source in a single sealed,
budgeted plan. [Optional setup](optional-tools.ko.md) requires explicit consent
before installing each external tool. Next validate real client compatibility,
measure token use and candidate recall, and simplify the complete operator workflow.

[Git diff context](git-diff-review.ko.md) restricts the existing discovery
workflow to verified changed-line slices chosen from an operator-generated
patch. Original assessments and the independent three-role policy remain
unchanged. Dependency-aware expansion, reviewed-result caching, real model
usage and recall evaluation remain future work.


The [project policy gate](project-policy.ko.md) adds an offline organizational
decision over the existing sealed assessment and matching prepared bundle.
It supports fixed detector/scope/version requirements, optional observation
freshness, unresolved-candidate thresholds, tool-native severity rules and
expiring exact candidate exceptions without changing three-role consensus.
Actual enterprise enforcement, current-checkout binding, protected policy/key
management and real client/scanner acceptance remain separate gates.


[Light and Deep review modes](review-modes.ko.md) reduce setup friction for
individual developers while keeping organizational gates optional. Real
provider token/cost measurements, candidate recall tradeoffs, reviewed revision
binding and deployment enforcement still require independent validation.


[Custom review profiles](custom-profile.ko.md) allow individual and team
operators to generate and reuse explicitly selected configuration rather than
repeating CLI options. Profile selection does not replace the separate
organization policy or execution authorization. The next usability gates
remain simpler end-to-end setup, reviewed revision binding and actual
client/scanner acceptance.

The [assessment coordinator](assessment-coordinator.ko.md) combines offline
preparation and review preview and adds explicit progress inspection across
manual workspaces or matching saved reports. Shared mode/selection handling
avoids separate defaults for preview and execution. The portable
`magi-assess` skill guides these steps while leaving independent votes to
individual reviewers. Real Codex/Claude acceptance, revised-source binding,
automatic workflow resumption and measured costs remain open.

[Selected source Git revision checks and snapshot deltas](assessment-revision.ko.md)
add local comparison of authenticated inventories and explicit matching of an
anchored assessment's selected bytes to trusted local Git HEAD. Scope-wide
revision provenance, dependency-aware expansion, safe policy-integrated
revision enforcement, repeated-review caching and real usage measurement
remain open. Earlier votes are not carried forward by this workflow.

[Bounded graph relationship hints](source-relations.ko.md) now extend
verified incremental contexts using an operator-supplied coordinate graph
for caller/callee/import/reference hints. Light/Deep and explicit range
limits constrain expansion without sacrificing the original diff slices.
The existing discovery and single-candidate three-role review bindings can
use the resulting sealed context. Actual CodeGraph query compatibility,
relation expansion in batch source-review plans, measured provider
token/cost and candidate recall remain separate gates.

[Relation-aware source review plans](source-review-plan.ko.md) now extend
the existing three-role batch flow with per-candidate optional graph ranges,
mandatory base prompt reservation, deterministic residual budget allocation
and sealed warning metadata. Prior v1 plans remain compatible. Candidate
recall and monetary/token usage, direct approved graph query integration
and real mixed-client acceptance remain independent release gates.

[Explicit hosted checkpoints](batch-review.md#resume-an-interrupted-review-optional)
preserve normalized role results, skip completed sessions, and expose
bounded failed/in-flight retries under exact resume approval. This reduces
avoidable repeated inference after interruption; provider usage, distributed
durability, rollback prevention, cross-round caching and real mixed-provider
acceptance are still separate gates.

[Source discovery quality benchmark](source-benchmark.ko.md) provides a
fixed balanced twelve-case Spring/Django static source corpus and strict
offline proposal scoring with framework/control breakdown, duplicate and
unmatched accounting, and unresolved states. This establishes a repeatable
baseline for prompt or provider comparisons; actual model runs, runtime
verification, broader independent fixtures and recall/cost measurement
remain separate release gates.

[Framework-specific source review guidance](framework-guidance.ko.md) adds
optional versioned Django/DRF and Spring MVC/Security checklists to discovery
and independent source review, with exact guided plan budgets, approval and
checkpoint binding. The earlier source discovery benchmark can record a
declared guide for before/after comparisons. Actual precision/recall and cost
improvements remain unmeasured; no execution or coverage authority is added.
