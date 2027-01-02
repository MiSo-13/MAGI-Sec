# MAGI-Sec documentation

[Home](../README.md) · [한국어 README](../README.ko.md)

Start with the quickstart, then choose the guide for your input and review method. You do not need to read every document or install every tool.

## Getting started / 처음 시작

| Goal / 목적 | Guide |
| --- | --- |
| First project, step by step | [실제 프로젝트 빠른 시작](project-quickstart.ko.md) |
| Windows, macOS, Linux, WSL2, ChromeOS | [Platform setup](platforms.md), [한국어 설치 안내](platforms.ko.md) |
| Prepare and collect scanner findings offline | [Integrated assessment workflow](assessment-workflow.md) |
| Use the coordinator skill | [통합 점검 코디네이터](assessment-coordinator.ko.md) |
| Select review effort and settings | [Light / Deep](review-modes.ko.md), [Custom profiles](custom-profile.ko.md) |
| Understand three-role decisions | [Consensus policy](consensus.md) |

## Candidate inputs / 취약점 후보 준비

| Input | Guide |
| --- | --- |
| Scanner result formats and scope | [Scanner import](scanner-import.md) |
| HTTP(S) Nuclei findings | [Nuclei import](nuclei-import.md) |
| Dependency versions and advisory data | [Offline OSV comparison](advisory-check.md) |
| Secret detection metadata | [Gitleaks import](gitleaks-import.md) |
| Infrastructure configuration findings | [Trivy config / Checkov](iac-import.md) |
| AI-reviewed source code | [AI source discovery](source-discovery.ko.md) |
| Approved source files and locations | [Source snapshots](source-snapshot.ko.md) |
| Smaller source context and token-aware navigation | [CodeGraph / ast-grep](codegraph.ko.md), [Optional tool setup](optional-tools.ko.md) |
| Review only changed code and related ranges | [Git diff context](git-diff-review.ko.md), [Source relationships](source-relations.ko.md) |
| Stack-specific checklists | [Spring / Django guidance](framework-guidance.ko.md) |

## Independent reviews / 독립 검토

| Goal | Guide |
| --- | --- |
| Operate separate AI sessions yourself | [Manual review](manual-review.md) |
| Configure and diagnose an automated client | [Experimental automated review](automated-review.md) |
| Preview, run or resume a multi-candidate assessment | [Batch review](batch-review.md) |
| Review one approved source context | [Source-context review](source-context-review.ko.md) |
| Limit context across multiple source candidates | [Source review plans](source-review-plan.ko.md) |

## Results and follow-up / 결과 및 사후 관리

| Goal | Guide |
| --- | --- |
| Create a developer work list | [Developer handoff](assessment-handoff.ko.md) |
| Export to a local consumer | [SARIF](assessment-sarif.ko.md) |
| Apply organization-managed criteria | [Project policy](project-policy.ko.md) |
| Compare two separate assessments | [Retest](assessment-retest.md) |
| Check selected source bytes against a Git revision | [Revision and snapshot comparison](assessment-revision.ko.md) |

## Evaluation and maintainers / 품질 검증과 개발

- Benchmarks: [Local API](local-benchmark.md), [Django/DRF](django-benchmark.md), [Spring](spring-benchmark.md), [Source discovery](source-benchmark.ko.md)
- Scanner labs: [Nuclei](nuclei-lab.md), [Semgrep](semgrep-lab.md), [Trivy](trivy-lab.md)
- [Architecture](architecture.md) · [Requirements](requirements.md) · [Roadmap](roadmap.md)
- [v0.1 completion criteria](v0.1-completion.ko.md) · [Offline distribution validation](release-validation.ko.md)
- [Contributing](../CONTRIBUTING.md) · [Security reporting](../SECURITY.md)

The lab and release documents state what is verified and what remains untested. Use only authorized inputs and keep private reports, keys and source data out of version control.
