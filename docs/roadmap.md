# Development roadmap

This is a proposed sequence, not a release commitment.

| Stage | Deliverables | Exit gate |
| --- | --- | --- |
| 0 — Foundation | Public documentation, policies, package skeleton, CI and contribution workflow | Repository checks pass; maintainers review the architecture |
| 1 — Consensus core (implemented; merged, remote CI not verified) | Typed candidate/evidence/assessment models, deterministic 3-participant policy, complete vote and evidence unit tests | All consensus cases pass; no AI provider or live target required |
| 2 — Orchestration and skills (2A, experimental 2B adapters implemented; live gate pending) | Offline collector and canonical skill/installer (2A); independent participant execution and real-client verification (2B); canonical skills, Codex and Claude Code installation paths, real client adapters and mock provider, bounded local inputs and report contract | Synthetic isolated run; real Codex-only, Claude-only and mixed compatibility checks documented |
| 3 — Verification harness (3A–3J offline detector/advisory, experimental hosted assessment and local/Django fixture evaluation implemented; live gates pending) | Exact HTTP(S) origin import scope, pseudonymized Nuclei JSONL import and candidate batch export (3A); provider-neutral Semgrep/Trivy/Nuclei import (3B); offline OSV advisory version comparison (3C), metadata-only Gitleaks import (3D), Trivy config/Checkov IaC import (3E), sealed multi-source offline assessment/collection (3F), bounded opt-in batch client execution (3G), fixed in-process API-policy evidence and labeled benchmark (3H), bounded hosted benchmark integration and per-role metrics (3I), authoritative advisory applicability and constrained real scanner integrations (pending), opt-in real Django/DRF API/auth/ORM/file fixture corpus (3J), Spring and other framework fixtures (pending) | Scope, redaction, budget and failure tests pass; local benign Nuclei positive/negative integration verified |
| 4 — Practical CLI and evaluation | Clean installation, stable CLI/configuration, JSON/Markdown outputs, optional additional providers, additional realistic Spring/Django synthetic examples and evaluation corpus | End-to-end workflow, real client and detector release gates; reproducible evaluation with coverage and false positives reported |
| 5 — Ecosystem | Packaging, integration guidance, SARIF/CI support, optional MCP adapter, extension author docs | Release-readiness and security review |

See the [product requirements and release acceptance criteria](requirements.md). The pure [consensus core](consensus.md) is implemented with local deterministic regression tests; remote CI verification remains separate. Stage 2A introduces the [manual review workflow](manual-review.md). Stage 2B introduces [experimental isolated CLI adapters](automated-review.md). Real authorized client inference and skill invocation checks remain required before asserting interoperability. The initial three roles, status semantics and evidence rules are described in [architecture](architecture.md). Revisit changes to consensus or execution authority before implementation.

For enterprise use, prioritize the [multi-detector workflow](scanner-import.md),
[offline OSV comparison](advisory-check.md), authoritative CVE applicability, real client/scanner acceptance on approved secure
and vulnerable fixtures, auditable execution budgets and retest/reporting.
Do not advertise production readiness until these gates are demonstrably met.

Following [integrated offline assessment preparation and collection](assessment-workflow.md), [bounded hosted batch execution](batch-review.md) and [fixed local benchmark with optional hosted reviewer integration](local-benchmark.md), prioritize real authorized framework/scanner/client acceptance and larger evaluated corpora. The current verified evidence authority is limited to the built-in local and [Django/DRF](django-benchmark.md) synthetic fixture scopes. Planned complementary integrations include SBOM and authoritative OSV/vendor advisory applicability, Docker Compose and controlled API/auth verification. Add real execution
and secure/vulnerable fixtures before claiming support; the core remains tool-neutral.
