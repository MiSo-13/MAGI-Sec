"""Small, trusted framework checklists for explicitly selected source review.

Prompts ask defensive review questions, not conclusions or execution steps.
No guide is inferred from source, detector output, or the assessed repository.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json

from magi_sec.domain.models import ParticipantRole

from .detector_identity import DetectorInputError

FRAMEWORKS = ("django", "spring")
GUIDANCE_VERSION = "magi-framework-guidance/1"

_COMMON = (
    "Check only applicable paths in the supplied code. Distinguish authentication from "
    "object authorization and explicit policy from framework defaults. "
    "A missing snippet, annotation, or header is not by itself proof. "
    "Identify missing context rather than assume it. "
)
_ROLE_FOCUS = {
    ParticipantRole.ANALYZER: "Trace the protected operation from caller identity through authorization to data access.",
    ParticipantRole.VERIFIER: "Check whether the supplied code and observations actually establish each prerequisite.",
    ParticipantRole.AUDITOR: "Look for effective mitigating controls and alternative explanations; challenge incomplete context.",
}
_CHECKLISTS = {
    "django": (
        "Django/DRF: inspect effective authentication_classes and permission_classes, "
        "including settings, get_permissions and per-action overrides. "
        "Check get_queryset owner/tenant scope for list and detail; verify object permission "
        "checks in custom get_object/actions and create/update ownership from trusted identity. "
        "Inspect serializer writable fields and raw SQL parameterization. "
        "Consider CSRF for cookie/session authentication, upload/download authorization, "
        "path containment and cache policy for sensitive responses."
    ),
    "spring": (
        "Spring MVC/Security: inspect applicable SecurityFilterChain selection, matcher order "
        "and request/method authorization, including whether method security is enabled. "
        "Check principal/tenant provenance and controller-service-repository owner/tenant "
        "constraints, not merely an authenticated route. "
        "Inspect input binding, parameterized queries, CSRF for cookie/session authentication, "
        "file access authorization, path containment and cache policy for sensitive responses."
    ),
}


@dataclass(frozen=True, slots=True)
class FrameworkGuidance:
    framework: str

    def __post_init__(self) -> None:
        if not isinstance(self.framework, str) or self.framework not in FRAMEWORKS:
            raise DetectorInputError("unsupported framework guidance")

    def text(self, role: ParticipantRole | None = None) -> str:
        focus = ("Propose only concrete, localized suspected issues; do not treat this checklist as findings."
                 if role is None else _ROLE_FOCUS[role])
        return "Framework review guidance: " + _COMMON + _CHECKLISTS[self.framework] + " " + focus + "\n"

    def summary(self) -> dict[str, str]:
        # Digest covers every rendered variant, including the discovery and
        # distinct role-specific instructions. Exact content changes require
        # a new approval and cannot silently reuse a sealed guided plan.
        variants = {"discovery": self.text(), **{role.value: self.text(role) for role in ParticipantRole}}
        raw = json.dumps({"version": GUIDANCE_VERSION, "framework": self.framework, "prompts": variants},
                         ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
        return {"framework": self.framework, "version": GUIDANCE_VERSION,
                "guidance_sha256": hashlib.sha256(raw).hexdigest()}


def framework_guidance(name: str | None) -> FrameworkGuidance | None:
    return FrameworkGuidance(name) if name is not None else None


def load_guidance_reference(value: object) -> FrameworkGuidance:
    if not isinstance(value, dict) or set(value) != {"framework", "version", "guidance_sha256"}:
        raise DetectorInputError("invalid framework guidance reference")
    guidance = FrameworkGuidance(value["framework"])
    if value != guidance.summary():
        raise DetectorInputError("framework guidance version or digest changed; prepare a new plan")
    return guidance


def require_guidance_approval(guidance: FrameworkGuidance | None, approved: str | None,
                              *, dry_run: bool = False) -> None:
    if dry_run or guidance is None:
        if approved is not None:
            raise DetectorInputError("framework guidance approval applies only to a guided live run")
    elif approved != guidance.summary()["guidance_sha256"]:
        raise DetectorInputError("exact framework guidance digest approval from preview is required")
