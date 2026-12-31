"""Allowlisted fixture corpus definitions, not user-defined execution plugins."""

from __future__ import annotations

from dataclasses import dataclass, replace

from magi_sec.application.detector_identity import DetectorInputError

from .local_fixtures import CASES, CORPUS_VERSION, FIXTURE_SCOPE, Control, FixtureCase


@dataclass(frozen=True, slots=True)
class FixtureCorpus:
    name: str
    version: str
    scope_id: str
    asset: str
    observation_source: str
    observation_method: str
    evidence_source: str
    evidence_method: str
    evaluation_scope: str
    cases: tuple[FixtureCase, ...]


LOCAL_CORPUS = FixtureCorpus(
    "local", CORPUS_VERSION, FIXTURE_SCOPE, "in-process-synthetic-api",
    "in-process fixture response", "bounded local behavior check",
    "built-in local fixture verifier", "two fresh in-process probe sequences",
    "built_in_in_process_fixtures_only", CASES,
)

# Same policy-pair structure, separate identities and trusted evidence scope.
# Membership activity is an application authorization policy, distinct from
# Django's actual User.is_active handling by TokenAuthentication.
DJANGO_CASES = tuple(
    replace(
        case, case_id=case.case_id.replace("api-", "drf-"),
        policy=("An inactive tenant membership may not read the protected summary."
                if case.control is Control.ACTIVE else case.policy),
    )
    for case in CASES
)
DJANGO_CORPUS = FixtureCorpus(
    "django", "magi-django-drf-api/1", "magi-synthetic-django-drf-api", "django-drf-synthetic-api",
    "DRF in-process test-client response", "bounded DRF and SQLite behavior check",
    "built-in Django/DRF fixture verifier", "two fresh DRF test-client and SQLite fixture sequences",
    "built_in_django_drf_fixture_only", DJANGO_CASES,
)

SPRING_CASES = tuple(
    replace(case, case_id=case.case_id.replace("api-", "spring-"),
            policy=("The protected summary requires a valid signed, unexpired bearer JWT."
                    if case.control is Control.AUTHENTICATED else
                    "An inactive application account may not read the protected summary."
                    if case.control is Control.ACTIVE else
                    "Only the owning account in the tenant may download a private report."
                    if case.control is Control.OWNER else case.policy))
    for case in CASES
)
SPRING_CORPUS = FixtureCorpus(
    "spring", "magi-spring-api/1", "magi-synthetic-spring-api", "spring-synthetic-api",
    "Spring MockMvc response", "bounded in-process Spring Security and MVC behavior check",
    "built-in Spring fixture verifier", "two fresh Spring MVC/Security context sequences",
    "built_in_spring_fixture_only", SPRING_CASES,
)

CORPORA = (LOCAL_CORPUS, DJANGO_CORPUS, SPRING_CORPUS)


def corpus_by_name(name: str) -> FixtureCorpus:
    for corpus in CORPORA:
        if corpus.name == name:
            return corpus
    raise DetectorInputError("unsupported benchmark corpus")


def corpus_by_version(version: object) -> FixtureCorpus:
    for corpus in CORPORA:
        if corpus.version == version:
            return corpus
    raise DetectorInputError("unsupported benchmark corpus version")
