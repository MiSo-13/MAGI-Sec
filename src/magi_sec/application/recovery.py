"""Fixed operator guidance for unsuccessful independent review roles."""

from magi_sec.domain.models import AssessmentState


def incomplete_role_action(state: AssessmentState) -> str:
    """Return a review suggestion, not retry authority or proof of cause."""
    return {
        AssessmentState.AUTH_FAILED: "CHECK_PROVIDER_CONFIGURATION",
        AssessmentState.TIMEOUT: "REVIEW_TIMEOUT_AND_COST",
        AssessmentState.CANCELLED: "REVIEW_INTERRUPTION",
        AssessmentState.INVALID: "CHECK_REQUEST_AND_CLIENT_OUTPUT",
        AssessmentState.UNAVAILABLE: "CHECK_CLIENT_AND_ISOLATION",
        AssessmentState.FAILED: "INVESTIGATE_SESSION_FAILURE",
    }[state]
