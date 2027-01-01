"""Deterministic human-review scheduling and conditional remediation guidance.

Native severity and consensus are unverified scheduling signals, not risk
scores. Guidance is fixed, defensive text; it never executes or attributes
a particular root cause to the assessed system.
"""

from __future__ import annotations

from magi_sec.domain.models import FindingStatus

PRIORITIES = ("REVIEW_FIRST", "REVIEW_NEXT", "ROUTINE_REVIEW")
HIGH_NATIVE_LABELS = frozenset({"critical", "high", "error"})

_TOOL_GUIDANCE = {
    "nuclei": (
        "Check the original scoped observation, reviewed template, affected product/configuration and applicability.",
        "If confirmed, apply the relevant vendor fix or approved configuration mitigation and safely retest.",
    ),
    "semgrep": (
        "Inspect the rule's reported location, input-to-operation path and effective mitigating controls.",
        "If confirmed, correct the affected source control and add focused positive and negative regression tests.",
    ),
    "trivy": (
        "Check the affected component, resolved version, deployment use and authoritative advisory applicability.",
        "If applicable and confirmed, plan an approved fixed-version or configuration change and verify the resolved inventory.",
    ),
    "gitleaks": (
        "Have the authorized credential owner inspect the private detector record; never expose or try the suspected credential.",
        "If the owner confirms exposure, follow the incident process for revocation/rotation and removal from approved locations.",
    ),
    "trivy-config": (
        "Compare the reported configuration rule with effective settings, intended policy and legitimate exceptions.",
        "If confirmed, update the version-controlled configuration and verify the effective result in an authorized environment.",
    ),
    "checkov": (
        "Compare the reported infrastructure rule with the resolved configuration, deployment policy and approved exceptions.",
        "If confirmed, update the infrastructure definition and verify the effective configuration before deployment.",
    ),
    "source-review": (
        "Inspect the authorized source around the anchored candidate, relevant call paths and mitigating controls.",
        "If confirmed, correct the specific control and verify allowed and denied behavior in an authorized test environment.",
    ),
}
# Only declared source-review CWE labels select these topic-specific suggestions.
# Other detectors retain their original, tool-specific rule identities.
_CWE_GUIDANCE = {
    "CWE-287": (
        "Verify how the effective authentication policy establishes a trusted principal before protected operations.",
        "If confirmed, enforce the required authentication at the applicable boundary and test denied unauthenticated access.",
    ),
    "CWE-306": (
        "Verify the effective authentication requirement for the protected operation, including upstream controls.",
        "If confirmed, enforce authentication and verify the protected and intentionally public paths separately.",
    ),
    "CWE-639": (
        "Verify object lookup and ownership/tenant restrictions using the authenticated principal.",
        "If confirmed, enforce object-level authorization in the applicable lookup or service boundary and test allowed/denied access.",
    ),
    "CWE-862": (
        "Verify effective authorization at the route, action, object and service boundaries relevant to the candidate.",
        "If confirmed, enforce the required authorization and test authorized and unauthorized principals with synthetic records.",
    ),
    "CWE-863": (
        "Verify that the effective authorization decision uses the intended identity, role, ownership and tenant policy.",
        "If confirmed, correct the authorization decision and add regression checks for the affected policy.",
    ),
    "CWE-525": (
        "Verify the sensitivity of the response and the effective cache policy across application and intermediaries.",
        "If confirmed against the required policy, configure appropriate cache restrictions and verify the response.",
    ),
    "CWE-89": (
        "Inspect the relevant database operation and how untrusted input is passed to it.",
        "If confirmed, use parameterized database operations and appropriate input validation; test the corrected behavior.",
    ),
    "CWE-22": (
        "Verify the authorized file boundary and how resolved paths are checked.",
        "If confirmed, enforce path containment and object authorization; test permitted and rejected synthetic paths.",
    ),
    "CWE-352": (
        "Verify the effective browser authentication mechanism and request-forgery protections for state changes.",
        "If confirmed, apply the appropriate request-forgery defense and verify the application's actual authentication flow.",
    ),
}


def review_priority(status: str, severities: tuple[str, ...], incomplete: bool) -> tuple[str, list[str]]:
    reasons = []
    if status == FindingStatus.POTENTIAL.value:
        reasons.append("POSITIVE_MAJORITY_UNVALIDATED")
    if HIGH_NATIVE_LABELS.intersection(severities):
        reasons.append("ELEVATED_NATIVE_LABEL")
    if reasons:
        return PRIORITIES[0], reasons
    if incomplete:
        reasons.append("INCOMPLETE_PARTICIPANT_RESULTS")
    if not severities or "unknown" in severities:
        reasons.append("UNKNOWN_NATIVE_SEVERITY")
    if reasons:
        return PRIORITIES[1], reasons
    return PRIORITIES[2], ["OTHER_UNVALIDATED_CANDIDATE"]


def action_guidance(tool: str, weakness: str) -> dict[str, str]:
    topic = _CWE_GUIDANCE.get(weakness.removeprefix("source-review:")) if tool == "source-review" else None
    verify, mitigate = topic or _TOOL_GUIDANCE[tool]
    return {"verification": verify, "conditional_remediation": mitigate,
            "guidance_basis": "DECLARED_CWE" if topic else "DETECTOR_TYPE"}
