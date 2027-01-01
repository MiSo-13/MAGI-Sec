# MAGI Skills

The canonical [magi-review](magi-review/SKILL.md) skill guides one
independent, authorized read-only review and uses the shared
[verdict contract](magi-review/references/verdict.md).

Install it from the trusted installed MAGI-Sec package into a consuming project using
`magi-sec install-skill --project /path/to/project --client both`
(or choose `codex` or `claude`). See the [manual review guide](../docs/manual-review.md).
The package bundles these canonical files directly; use an explicit
`--checkout /path/to/trusted/MAGI-Sec` to choose a source checkout instead.
Actual client discovery/invocation and autonomous orchestration remain unverified.


The [magi-assess](magi-assess/SKILL.md) skill coordinates the authorized
workflow without casting independent votes. It uses `assessment-start`
and `assessment-status` for offline preparation and progress inspection.
Use `--skill magi-assess` for just the coordinator, or `--skill all`
for the supported skill set in the selected client project. Existing
files are never overwritten; resolve conflicting installed files explicitly.
Optional external tools and hosted executions still need separate approval.

The operator may choose [Light or Deep review effort](../docs/review-modes.ko.md)
when preparing source context or running an assessment. Individual participant
skills still perform one independent role; the profiles do not authorize
broader source access, skipped votes, installations or provider transfers.


An operator-owned `--profile` can save the selected effort, allowed budget
defaults and client preferences. Use only an explicitly provided trusted
profile; never automatically find or apply one in assessed source. See the
[custom profile guide](../docs/custom-profile.ko.md).
