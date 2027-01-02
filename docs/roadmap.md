# Development roadmap

The [v0.1 completion criteria](v0.1-completion.ko.md) define the frozen
feature baseline. The roadmap is an acceptance plan, not a commitment to
add features or a declaration of production readiness.

## Implemented baseline

| Area | Deliverables |
| --- | --- |
| Consensus | Three independent roles, evidence-aware decisions and explicit failures |
| Clients | Shared Codex/Claude skills, project-local installer and experimental isolated runners |
| Candidate inputs | Scanner imports, offline advisory comparisons, source discovery and approved context selection |
| Review workflow | Light/Deep/custom profiles, private workspaces, previews, checkpoints and reports |
| Follow-up | Retests, developer handoff, project policy, SARIF and selected-source revision checks |
| Evaluation | Fixed API, Spring/Django and source-discovery benchmarks; constrained scanner labs |

See the [documentation index](README.md) for the implemented workflows.

## Before the first release

The feature baseline is frozen. The [validation record](release-validation.ko.md)
documents installed-package regressions, offline CLI smoke tests and native
Windows/macOS Python 3.13 runner results. Those results do not validate actual
AI clients or scanners. Remaining work is acceptance and release-blocking
fixes, not new adapters or additional workflow features.

- Reproduce the [offline distribution validation](release-validation.ko.md) in the remaining clean environments, including WSL2 and ChromeOS Linux.
- Verify actual Codex and Claude skill discovery, independent single-client
  and mixed hosted reviews, authentication, isolation and failure handling.
- Verify the constrained Nuclei fixture and actual scanner import compatibility;
  reproduce the documented Semgrep and Trivy lab results.
- Measure quality and coverage on labelled secure and vulnerable fixtures,
  including false positives, unresolved decisions and provider usage.
- Test the end-to-end developer workflow and resolve release-blocking defects.

The detailed checklist remains in the [requirements](requirements.md) and
[v0.1 completion criteria](v0.1-completion.ko.md).

## After v0.1

Consider additional language/framework coverage, more provider and detector
adapters, authoritative advisory applicability, broader evaluation datasets,
and external consumer integrations. These are not current release
requirements. New feature development requires maintainer approval.
