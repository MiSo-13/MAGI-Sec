"""Offline application-prompt accounting, separate from execution authority."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.execution import Client, ParticipantConfig, ReviewCheckpoint
from magi_sec.application.review import ReviewRequest
from magi_sec.domain.models import ParticipantRole

from .local_cli import MAX_HOSTED_PROMPT_BYTES, build_prompt

SCHEMA = "magi-prompt-workload/1"
RoleKey = tuple[str, ParticipantRole]


@dataclass(frozen=True, slots=True)
class PromptRole:
    candidate_id: str
    role: ParticipantRole
    client: Client
    prompt_bytes: int

    @property
    def key(self) -> RoleKey:
        return self.candidate_id, self.role


def _aggregate(rows: Sequence[PromptRole]) -> dict:
    clients = {}
    total = 0
    oversized = []
    largest = 0
    for row in rows:
        size = row.prompt_bytes
        exceeds = int(size > MAX_HOSTED_PROMPT_BYTES)
        total += size
        if exceeds:
            oversized.append({"candidate_id": row.candidate_id, "role": row.role.value,
                              "client": row.client.value, "application_prompt_bytes": size})
        largest = max(largest, size)
        group = clients.setdefault(row.client.value, {"role_sessions": 0, "application_prompt_bytes": 0,
                                                      "over_transport_limit_roles": 0})
        group["role_sessions"] += 1
        group["application_prompt_bytes"] += size
        group["over_transport_limit_roles"] += exceeds
    return {
        "role_sessions": len(rows), "application_prompt_bytes": total,
        "max_single_prompt_bytes": largest, "over_transport_limit_roles": len(oversized),
        **({"oversized_roles": oversized} if oversized else {}),
        "by_client": {name: clients[name] for name in sorted(clients)},
    }


@dataclass(frozen=True, slots=True)
class PromptWorkload:
    """One small size record per planned role; no prompt text is retained."""

    rows: tuple[PromptRole, ...]

    def eligible_keys(self, requests: Sequence[ReviewRequest], checkpoint: ReviewCheckpoint) -> frozenset[RoleKey]:
        by_id = {request.candidate.candidate_id: request for request in requests}
        # Called under the same checkpoint lock used by the resume preview.
        return frozenset(row.key for row in self.rows
                         if checkpoint.can_dispatch(by_id[row.candidate_id], row.role))

    def summary(self, *, resume_eligible: frozenset[RoleKey] | None = None,
                dispatched: frozenset[RoleKey] | None = None) -> dict:
        all_keys = frozenset(row.key for row in self.rows)
        if resume_eligible is not None and not resume_eligible <= all_keys:
            raise DetectorInputError("invalid prompt workload resume inventory")
        if dispatched is not None and not dispatched <= (all_keys if resume_eligible is None else resume_eligible):
            raise DetectorInputError("invalid prompt workload dispatch inventory")
        planned = _aggregate(self.rows)
        result = {
            "schema_version": SCHEMA,
            "measurement": "MAGI_APPLICATION_PROMPT_UTF8_BYTES",
            "transport_prompt_limit_bytes": MAX_HOSTED_PROMPT_BYTES,
            "provider_usage_measured": False,
            "token_limit_enforced": False,
            "billing_limit_enforced": False,
            "planned": planned,
        }
        if resume_eligible is not None:
            eligible = _aggregate(tuple(row for row in self.rows if row.key in resume_eligible))
            result["resume_eligible"] = eligible
            result["excluded_from_resume"] = {
                "role_sessions": planned["role_sessions"] - eligible["role_sessions"],
                "application_prompt_bytes": planned["application_prompt_bytes"] - eligible["application_prompt_bytes"],
            }
        if dispatched is not None:
            result["dispatched_attempts"] = _aggregate(tuple(row for row in self.rows if row.key in dispatched))
        return result


def _verified_source_sizes(preview: Mapping) -> dict[str, Mapping[str, int]]:
    """Reuse already computed sizes from the internally generated source preview."""
    single = preview.get("source_review")
    plan = preview.get("source_review_plan")
    if single is None and plan is None:
        return {}
    if single is not None and plan is not None:
        raise DetectorInputError("ambiguous prompt workload source selection")
    summaries = [single] if single is not None else plan["candidates"]
    sizes = {}
    total = 0
    for item in summaries:
        ident, values = item["candidate_id"], item["prompt_bytes_by_role"]
        if (ident in sizes or set(values) != {role.value for role in ParticipantRole}
                or any(type(value) is not int or value <= 0 for value in values.values())
                or sum(values.values()) != item["planned_prompt_bytes"]):
            raise DetectorInputError("invalid source prompt size inventory")
        sizes[ident] = values
        total += sum(values.values())
    if plan is not None and total != plan["planned_prompt_bytes"]:
        raise DetectorInputError("invalid source plan prompt size total")
    return sizes


def measure_prompt_workload(requests: Sequence[ReviewRequest], candidate_ids: Sequence[str],
                            configs: Mapping[ParticipantRole, ParticipantConfig], preview: Mapping) -> PromptWorkload:
    """Count exact application bytes using the runtime builder or verified source sizes.

    The preview is produced internally by the existing verified batch planner,
    never read from an unauthenticated external file. A synthetic run ID uses
    the same ASCII width as the real role + UUID. No prompts are output/stored,
    no credentials are read, and no client or tokenizer is used.
    """
    selected = set(candidate_ids)
    source_sizes = _verified_source_sizes(preview)
    if ("source_review" in preview or "source_review_plan" in preview) and source_sizes.keys() != selected:
        raise DetectorInputError("source prompt size selection does not match the evaluation plan")
    rows = []
    for request in requests:
        ident = request.candidate.candidate_id
        if ident not in selected:
            continue
        for role in ParticipantRole:
            size = (source_sizes[ident][role.value] if source_sizes else
                    len(build_prompt(request, role, f"{role.value}-{'0' * 32}")))
            rows.append(PromptRole(ident, role, configs[role].client, size))
    if len(rows) != len(candidate_ids) * len(ParticipantRole):
        raise DetectorInputError("invalid planned prompt workload selection")
    return PromptWorkload(tuple(rows))


def dispatched_role_keys(report: dict) -> frozenset[RoleKey]:
    """Project only adapter entry events from the internally generated report."""
    return frozenset((finding["candidate_id"], ParticipantRole(session["role"]))
                     for finding in report["findings"] for session in finding["execution"]["sessions"]
                     if session["dispatched"])
