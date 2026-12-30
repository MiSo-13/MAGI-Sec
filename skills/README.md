# MAGI Skills

This directory will contain reusable security assessment skills. No executable skill has been released yet.

Each future skill should follow the [Agent Skills format](https://agentskills.io/), including a `SKILL.md` with name, description, prerequisites, authorized workflow, evidence requirements and limitations. Include only necessary `scripts/`, `references/` and templates; execution authorization remains the responsibility of the harness.

Maintain a single canonical skill package in this directory. The planned installer should copy only selected whole skills into the consuming project's documented Codex (.agents/skills/) or Claude Code (.claude/skills/) discovery path, refuse conflicts without explicit approval, and validate installations independently. No client-specific frontmatter is required for shared skills. Runtime orchestration is distinct from skill installation. See [requirements](../docs/requirements.md#r1--first-class-codex-and-claude-code-support).

Initial candidates: security review, API security, authentication and authorization, file security. See the [roadmap](../docs/roadmap.md).
