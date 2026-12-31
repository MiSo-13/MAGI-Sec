"""Fixed, in-process API policy fixtures. Never starts a service or accepts targets."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from magi_sec.domain.models import CheckState, EvidenceDirection, RequiredCheck

CORPUS_VERSION = "magi-local-api/1"
FIXTURE_SCOPE = "magi-synthetic-local-api"
REQUIRED_CHECKS = frozenset(("authorized-baseline", "policy-observation", "repeat"))


class Control(StrEnum):
    AUTHENTICATED = "authenticated-principal"
    ACTIVE = "active-account"
    OWNER = "object-owner"
    TENANT = "tenant-boundary"
    ADMIN = "admin-role"
    CACHE = "download-no-store"


@dataclass(frozen=True, slots=True)
class Principal:
    account: str
    tenant: str
    admin: bool = False
    active: bool = True


@dataclass(frozen=True, slots=True)
class Record:
    owner: str
    tenant: str


@dataclass(frozen=True, slots=True)
class Response:
    status: int
    marker: bool = False
    cache_control: str = ""


OWNER = Principal("fixture-account-a", "fixture-tenant-a")
PEER = Principal("fixture-account-b", "fixture-tenant-a")
OTHER_TENANT = Principal("fixture-account-c", "fixture-tenant-b")
ADMIN = Principal("fixture-admin", "fixture-tenant-a", admin=True)
INACTIVE = Principal("fixture-disabled", "fixture-tenant-a", active=False)
REPORT = Record(OWNER.account, OWNER.tenant)


class SyntheticAPI:
    """Application-level checks on fixed identities and a single synthetic record.

    The optional omitted control produces a deliberately deficient test
    double. There is no HTTP listener, filesystem access, token handling,
    real account, or request from an external caller.
    """

    def __init__(self, omitted: Control | None) -> None:
        self.omitted = omitted

    def _principal_gate(self, principal: Principal | None) -> Response | None:
        if principal is None and self.omitted is not Control.AUTHENTICATED:
            return Response(401)
        if principal is not None and not principal.active and self.omitted is not Control.ACTIVE:
            return Response(403)
        return None

    def summary(self, principal: Principal | None) -> Response:
        return self._principal_gate(principal) or Response(200, True)

    def owned_report(self, principal: Principal, record: Record) -> Response:
        gate = self._principal_gate(principal)
        if gate:
            return gate
        if principal.tenant != record.tenant:
            return Response(403)
        if principal.account != record.owner and self.omitted is not Control.OWNER:
            return Response(403)
        return Response(200, True)

    def tenant_report(self, principal: Principal, record: Record) -> Response:
        gate = self._principal_gate(principal)
        if gate:
            return gate
        if principal.tenant != record.tenant and self.omitted is not Control.TENANT:
            return Response(403)
        return Response(200, True)

    def admin_summary(self, principal: Principal) -> Response:
        gate = self._principal_gate(principal)
        if gate:
            return gate
        if not principal.admin and self.omitted is not Control.ADMIN:
            return Response(403)
        return Response(200, True)

    def download(self, principal: Principal, record: Record) -> Response:
        permitted = self.owned_report(principal, record)
        if permitted.status != 200:
            return permitted
        policy = "private, max-age=60" if self.omitted is Control.CACHE else "private, no-store"
        return Response(200, True, policy)


@dataclass(frozen=True, slots=True)
class FixtureCase:
    case_id: str
    control: Control
    omitted: Control | None
    expected: EvidenceDirection
    weakness: str
    policy: str


# Labeling is a separate registry; the probe only evaluates observed behavior.
# IDs are intentionally neutral, but the public corpus is not a hidden holdout.
CASES = (
    FixtureCase("api-01", Control.OWNER, None, EvidenceDirection.REFUTES, "CWE-639",
                "Only an owning account in the tenant may read a private report."),
    FixtureCase("api-02", Control.AUTHENTICATED, Control.AUTHENTICATED, EvidenceDirection.SUPPORTS, "CWE-306",
                "The protected summary requires an authenticated principal."),
    FixtureCase("api-03", Control.CACHE, None, EvidenceDirection.REFUTES, "download-cache-policy",
                "The designated private download must include Cache-Control no-store."),
    FixtureCase("api-04", Control.TENANT, Control.TENANT, EvidenceDirection.SUPPORTS, "CWE-862",
                "Tenant-shared reports must remain within their owning tenant."),
    FixtureCase("api-05", Control.ADMIN, None, EvidenceDirection.REFUTES, "CWE-862",
                "Only an administrator may read the administrative summary."),
    FixtureCase("api-06", Control.ACTIVE, Control.ACTIVE, EvidenceDirection.SUPPORTS, "CWE-863",
                "An inactive account may not read the protected summary."),
    FixtureCase("api-07", Control.AUTHENTICATED, None, EvidenceDirection.REFUTES, "CWE-306",
                "The protected summary requires an authenticated principal."),
    FixtureCase("api-08", Control.OWNER, Control.OWNER, EvidenceDirection.SUPPORTS, "CWE-639",
                "Only an owning account in the tenant may read a private report."),
    FixtureCase("api-09", Control.TENANT, None, EvidenceDirection.REFUTES, "CWE-862",
                "Tenant-shared reports must remain within their owning tenant."),
    FixtureCase("api-10", Control.CACHE, Control.CACHE, EvidenceDirection.SUPPORTS, "download-cache-policy",
                "The designated private download must include Cache-Control no-store."),
    FixtureCase("api-11", Control.ACTIVE, None, EvidenceDirection.REFUTES, "CWE-863",
                "An inactive account may not read the protected summary."),
    FixtureCase("api-12", Control.ADMIN, Control.ADMIN, EvidenceDirection.SUPPORTS, "CWE-862",
                "Only an administrator may read the administrative summary."),
)


@dataclass(frozen=True, slots=True)
class ProbeObservation:
    baseline_ok: bool
    boundary: str
    direction: EvidenceDirection | None


@dataclass(frozen=True, slots=True)
class FixtureResult:
    observations: tuple[ProbeObservation, ...]
    direction: EvidenceDirection | None
    checks: tuple[RequiredCheck, ...]

    @property
    def valid(self) -> bool:
        return (
            self.direction in (EvidenceDirection.SUPPORTS, EvidenceDirection.REFUTES)
            and len(self.observations) == 2
            and self.observations[0] == self.observations[1]
            and self.observations[0].baseline_ok
            and self.observations[0].direction is self.direction
            and len(self.checks) == len(REQUIRED_CHECKS)
            and {check.check_id for check in self.checks} == REQUIRED_CHECKS
            and all(check.state is CheckState.COMPLETED for check in self.checks)
        )


def _allowed(response: Response) -> bool:
    return response.status == 200 and response.marker is True


def _access_probe(baseline: Response, boundary: Response) -> ProbeObservation:
    baseline_ok = _allowed(baseline)
    if _allowed(boundary):
        outcome, direction = "permitted-with-marker", EvidenceDirection.SUPPORTS
    elif boundary.status in (401, 403, 404) and boundary.marker is False:
        outcome, direction = "denied-without-marker", EvidenceDirection.REFUTES
    else:
        outcome, direction = "unexpected-response", None
    return ProbeObservation(baseline_ok, outcome, direction if baseline_ok else None)


def _probe(case: FixtureCase) -> ProbeObservation:
    api = SyntheticAPI(case.omitted)
    match case.control:
        case Control.AUTHENTICATED:
            return _access_probe(api.summary(OWNER), api.summary(None))
        case Control.ACTIVE:
            return _access_probe(api.summary(OWNER), api.summary(INACTIVE))
        case Control.OWNER:
            return _access_probe(api.owned_report(OWNER, REPORT), api.owned_report(PEER, REPORT))
        case Control.TENANT:
            return _access_probe(api.tenant_report(OWNER, REPORT), api.tenant_report(OTHER_TENANT, REPORT))
        case Control.ADMIN:
            return _access_probe(api.admin_summary(ADMIN), api.admin_summary(OWNER))
        case Control.CACHE:
            response = api.download(OWNER, REPORT)
            baseline_ok = _allowed(response)
            directives = {part.strip().lower() for part in response.cache_control.split(",")}
            no_store = "no-store" in directives
            return ProbeObservation(
                baseline_ok, "no-store-present" if no_store else "no-store-absent",
                (EvidenceDirection.REFUTES if no_store else EvidenceDirection.SUPPORTS) if baseline_ok else None,
            )
    raise ValueError("unsupported fixture control")


def execute_fixture(case: FixtureCase) -> FixtureResult:
    """Two fresh, bounded in-process probe sequences; no caller-provided code."""
    observations = []
    for _ in range(2):
        try:
            observations.append(_probe(case))
        except Exception:
            # No exception text or raw response material in the evaluation.
            observations.append(ProbeObservation(False, "probe-error", None))
    return summarize_observations(tuple(observations))


def summarize_observations(observations: tuple[ProbeObservation, ProbeObservation]) -> FixtureResult:
    """Derive coverage only from two consistent, successful probe observations."""
    first, second = observations
    baseline = first.baseline_ok and second.baseline_ok
    boundary = first.direction is not None and second.direction is not None
    repeated = boundary and first == second
    checks = tuple(
        RequiredCheck(name, CheckState.COMPLETED if complete else CheckState.UNAVAILABLE)
        for name, complete in (("authorized-baseline", baseline), ("policy-observation", boundary), ("repeat", repeated))
    )
    return FixtureResult(tuple(observations), first.direction if baseline and repeated else None, checks)
