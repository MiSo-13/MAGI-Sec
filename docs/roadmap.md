# Development roadmap

This is a proposed sequence, not a release commitment.

| Stage | Deliverables | Exit gate |
| --- | --- | --- |
| 0 — Foundation | Public documentation, policies, package skeleton, CI and contribution workflow | Repository checks pass; maintainers review the architecture |
| 1 — Consensus core | Typed candidate/evidence/assessment models, deterministic 3-participant policy, complete vote and evidence unit tests | All consensus cases pass; no AI provider or live target required |
| 2 — Orchestration and skills | Independent participant execution, mock provider, portable review skills, bounded local source inputs and report contract | Synthetic end-to-end run with isolated judgments; reproducible report |
| 3 — Verification harness | Explicit scope and permissions, limited test adapters and synthetic API/auth/file test fixtures | Scope, secret-redaction, budget and failure tests pass |
| 4 — Provider integrations and evaluation | Optional provider adapters, evaluation corpus, accuracy/coverage measurements, CLI and JSON/Markdown outputs | Documented reproducible evaluation and configured provider consent |
| 5 — Ecosystem | Packaging, integration guidance, SARIF/CI support, optional MCP adapter, extension author docs | Release-readiness and security review |

First implement the pure consensus core before external model calls or active network tests. The initial three roles, status semantics and evidence rules are described in [architecture](architecture.md). Revisit changes to consensus or execution authority before implementation.
