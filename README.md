# MAGI-Sec

**An AI security review harness for Codex and Claude Code.**

[한국어](README.ko.md) · [Documentation](docs/README.md) · [Security policy](SECURITY.md)

MAGI-Sec helps developers and security teams turn authorized code reviews and scanner results into evidence-based security decisions. It combines a reusable set of AI skills with a Python CLI that manages candidates, independent reviews, consensus, reports and retest history.

A skill tells an AI **how** to review. The harness manages **what** gets reviewed, by whom, under which limits, and how the results are combined. MAGI-Sec complements existing security scanners; it does not guarantee vulnerability or zero-day detection.

## How MAGI works

```mermaid
flowchart LR
    I["Code or scanner findings"] --> P["Candidate preparation"]
    P --> A["MAGI-01 Analyzer"]
    P --> V["MAGI-02 Verifier"]
    P --> U["MAGI-03 Auditor"]
    A --> C["Evidence-aware consensus"]
    V --> C
    U --> C
    C --> R["Report and retest"]
```

| Role | Responsibility |
| --- | --- |
| Analyzer | Inspect code, configuration and suspected weaknesses. |
| Verifier | Examine reproducible evidence and proposed checks. |
| Auditor | Challenge assumptions, false positives and evidence quality. |

For each candidate, three separately operated review sessions vote independently. Two agreeing votes are not enough to confirm a vulnerability: validated supporting evidence is also required. Missing votes and contradictory evidence are retained.

## Quick start

### 1. Install

Requires Python 3.12+. WSL2 is optional on Windows. Native Windows/macOS offline workflows passed hosted runner validation with Python 3.13; manual AI client invocation is not yet verified. WSL2 is useful for Linux source snapshots and meeting automated review isolation requirements. See [platform installation and compatibility](docs/platforms.md).

The commands below use a Linux/macOS/WSL2/ChromeOS Linux shell. For Windows PowerShell, follow the [native quickstart](docs/platforms.md#windows).

```bash
git clone https://github.com/MiSo-13/MAGI-Sec.git
cd MAGI-Sec
python -m venv .venv
source .venv/bin/activate
python -m pip install .
magi-sec --version
```

No AI client, scanner, or API credential is needed for the offline workflow.

### 2. Try the offline demo

From the MAGI-Sec checkout, use the included synthetic scanner reports. The demo makes no model or scanner calls.

```bash
umask 077
RUN_DIR="$(mktemp -d)"
export MAGI_EVIDENCE_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"

magi-sec assessment-start --plan examples/assessment-plan.json \
  --output-dir "$RUN_DIR/round-01" --mode light --client codex

magi-sec assessment-status --run-dir "$RUN_DIR/round-01"
```

Expected: six imported sources, eight candidates, nine planned review sessions in Light mode and 24 pending roles across all candidates (8 × 3). The other candidates remain unreviewed. Exit code 3 from the status command means reviews are incomplete, not that the demo failed. No vulnerabilities have been verified.

For real assessments, securely retain the same private evidence key across retest rounds. Never commit the key, reports or private source data.

### 3. Use MAGI in your own project

Install the shared skills into an existing project you are authorized to review:

```bash
magi-sec install-skill --project /path/to/project --client codex --skill all
```

Choose `claude` for Claude Code or `both` for both clients. Matching skills are reused; conflicting files are not overwritten. No external tools are installed.

Approve any hosted-client access to project data before opening Codex or Claude Code. In that authorized project, ask:

> Use magi-assess to prepare a Light security review. Help me define the scope and inputs. Ask before installing optional tools or sending data to a provider.

With existing scanner results, start from an authorized report or plan. Without scanner results, [magi-discover](docs/source-discovery.ko.md) can guide read-only source candidate discovery.

The four skills are `magi-assess` (workflow), `magi-discover` (candidate discovery), `magi-review` (one independent role), and `magi-setup` (optional tool setup). Installing them does not automatically start three sessions. Start with [manual independent review](docs/manual-review.md) in your existing AI client; this is the intended path for native Windows/macOS and subscription login. Choose the [experimental automated batch runner](docs/batch-review.md) only if you have a compatible Linux isolation environment and API credentials.

## Choose review effort

| Mode | Default selection | Session limit | Batch time limit |
| --- | --- | ---: | ---: |
| Light | Up to 3 candidates | 9 | 4 min |
| Deep | All candidates within budget (up to 32 by default) | 96 | 30 min |

Both modes keep all three roles per candidate. Deep refuses a selection above its budget. Create a [custom profile](docs/custom-profile.ko.md) to select candidates, providers, models and budgets.

Preview without a model call:

```bash
magi-sec assessment-run --run-dir "$RUN_DIR/round-01" --mode light --client codex --dry-run
```

`prompt_workload` reports application prompt bytes by client, not actual model tokens or charges. See [review modes](docs/review-modes.ko.md).

## Integrations

| Area | Supported workflow |
| --- | --- |
| AI | Codex, Claude Code, mixed role configuration |
| Web / CVE candidates | Nuclei |
| Source code | Semgrep, AI proposals, optional Spring/Django guidance |
| Dependencies / advisories | Trivy, offline OSV version comparison |
| Secrets / infrastructure | Gitleaks, Trivy config, Checkov |
| Context selection | Git diff, optional CodeGraph and ast-grep |
| Reports | JSON, Markdown, SARIF, developer task list, comparisons and optional project policy |

Scanner integration primarily imports existing authorized results. Optional tools are installed only with explicit consent. Narrow source selection can reduce application prompt size; actual token savings have not been measured.

## Documentation

- [First real project (한국어)](docs/project-quickstart.ko.md) / [Integrated workflow (English)](docs/assessment-workflow.md)
- [Scanner inputs](docs/scanner-import.md) · [AI source discovery](docs/source-discovery.ko.md) · [CodeGraph and ast-grep](docs/codegraph.ko.md)
- [Manual review](docs/manual-review.md) · [Automatic review](docs/automated-review.md) · [Resume after interruption](docs/batch-review.md#resume-an-interrupted-review-optional)
- [Developer handoff](docs/assessment-handoff.ko.md) · [Retest](docs/assessment-retest.md) · [Documentation index](docs/README.md)

Automated hosted review is experimental: it requires a supported native Linux client, Bubblewrap, API credentials and explicit data-transfer approval. It does not reuse subscription login stores. Never run active checks against systems without permission.

**Status:** v0.1 feature baseline implemented; no published release yet. Offline packaging and CLI workflows have been validated. Actual Codex/Claude skill invocation, hosted inference, isolated Nuclei execution and real-world quality/cost remain release gates. See [validation and release criteria](docs/v0.1-completion.ko.md).

## Contributing

```bash
python -m unittest discover -s tests -v
```

[Contributing](CONTRIBUTING.md) · [Architecture](docs/architecture.md) · [Roadmap](docs/roadmap.md) · [Apache-2.0 license](LICENSE)
