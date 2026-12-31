"""Private optional Django/DRF lab worker; never exposes a network listener.

Only invoked in a fresh trusted interpreter by django_fixtures. All identities,
credentials, data and paths are generated or fixed in this module; no request
data, target, user Django settings or production database is accepted.
"""

from __future__ import annotations

from io import BytesIO
import json
import platform
import secrets
import sqlite3

from .fixture_corpus import DJANGO_CORPUS
from .local_fixtures import Control, FixtureCase, ProbeObservation, Response, _access_probe

WORKER_SCHEMA = "magi-django-fixture-worker/1"
MARKER = "MAGI-SYNTHETIC-FIXTURE"
# No URL patterns exist until the dedicated test worker is running.
urlpatterns: list = []


def _execute() -> dict:
    import django
    from django.conf import settings

    if settings.configured:
        raise RuntimeError("fixture worker requires fresh settings")
    settings.configure(
        SECRET_KEY=secrets.token_urlsafe(32),
        DEBUG=False, ALLOWED_HOSTS=["testserver"],
        ROOT_URLCONF=__name__, MIDDLEWARE=[],
        INSTALLED_APPS=["django.contrib.auth", "django.contrib.contenttypes", "rest_framework", "rest_framework.authtoken"],
        DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
        DEFAULT_AUTO_FIELD="django.db.models.AutoField",
        USE_TZ=True,
        LOGGING_CONFIG=None,
        REST_FRAMEWORK={
            "DEFAULT_AUTHENTICATION_CLASSES": ["rest_framework.authentication.TokenAuthentication"],
            "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
        },
    )
    django.setup()
    import rest_framework
    from django.contrib.auth.models import User
    from django.core.management import call_command
    from django.db import connection, models, transaction
    from django.http import FileResponse
    from django.urls import clear_url_caches, path
    from rest_framework.authtoken.models import Token
    from rest_framework.permissions import AllowAny, BasePermission, IsAdminUser, IsAuthenticated
    from rest_framework.response import Response as APIResponse
    from rest_framework.test import APIClient
    from rest_framework.views import APIView

    # The built-in authentication tables are real Django ORM tables on a
    # private in-memory SQLite backend. No application migration is loaded.
    call_command("migrate", verbosity=0, interactive=False)

    class Membership(models.Model):
        user = models.OneToOneField(User, on_delete=models.CASCADE)
        tenant = models.CharField(max_length=32)
        active = models.BooleanField(default=True)

        class Meta:
            app_label = "magi_fixture"

    class Report(models.Model):
        owner = models.ForeignKey(User, on_delete=models.CASCADE)
        tenant = models.CharField(max_length=32)
        payload = models.CharField(max_length=64)

        class Meta:
            app_label = "magi_fixture"

    with connection.schema_editor() as schema:
        schema.create_model(Membership)
        schema.create_model(Report)

    class ActiveMembership(BasePermission):
        def has_permission(self, request, view):
            return Membership.objects.filter(user_id=request.user.pk, active=True).exists()

    class FixtureView(APIView):
        control: Control | None = None
        omitted: Control | None = None

        def get_permissions(self):
            if self.control is Control.AUTHENTICATED and self.omitted is Control.AUTHENTICATED:
                return [AllowAny()]
            if self.control is Control.ACTIVE and self.omitted is not Control.ACTIVE:
                return [IsAuthenticated(), ActiveMembership()]
            if self.control is Control.ADMIN and self.omitted is not Control.ADMIN:
                return [IsAdminUser()]
            return [IsAuthenticated()]

        def get(self, request, pk: int):
            if self.control in (Control.AUTHENTICATED, Control.ACTIVE, Control.ADMIN):
                return APIResponse({"marker": MARKER})
            membership = Membership.objects.get(user_id=request.user.pk)
            records = Report.objects.filter(pk=pk)
            if self.control is not Control.TENANT or self.omitted is not Control.TENANT:
                records = records.filter(tenant=membership.tenant)
            if self.control in (Control.OWNER, Control.CACHE) and self.omitted is not Control.OWNER:
                records = records.filter(owner_id=request.user.pk)
            report = records.first()
            if report is None:
                return APIResponse({"detail": "Not found."}, status=404)
            if self.control is Control.CACHE:
                response = FileResponse(
                    BytesIO(report.payload.encode("ascii")),
                    as_attachment=True, filename="fixture.txt", content_type="application/octet-stream",
                )
                response["Cache-Control"] = (
                    "private, max-age=60" if self.omitted is Control.CACHE else "private, no-store"
                )
                return response
            return APIResponse({"marker": report.payload})

    # Deliberately deficient variants exist only as test-client views in this
    # worker. No WSGI server, ASGI server or listener is launched.
    urlpatterns[:] = [
        path(f"fixture/{case.case_id}/<int:pk>/", FixtureView.as_view(control=case.control, omitted=case.omitted))
        for case in DJANGO_CORPUS.cases
    ]
    clear_url_caches()

    def seed():
        credentials = {}
        users = {}
        for actor, tenant, active, staff in (
            ("owner", "tenant-a", True, False),
            ("peer", "tenant-a", True, False),
            ("outside", "tenant-b", True, False),
            ("administrator", "tenant-a", True, True),
            ("inactive-membership", "tenant-a", False, False),
        ):
            user = User.objects.create_user(username=actor, password=None, is_staff=staff)
            Membership.objects.create(user=user, tenant=tenant, active=active)
            credentials[actor] = Token.objects.create(user=user).key
            users[actor] = user
        record = Report.objects.create(owner=users["owner"], tenant="tenant-a", payload=MARKER)
        # Keep a second synthetic tenant record in the same database.
        Report.objects.create(owner=users["outside"], tenant="tenant-b", payload="MAGI-OTHER-SYNTHETIC")
        return credentials, record.pk

    def ask(case: FixtureCase, token: str | None, pk: int) -> Response:
        client = APIClient(raise_request_exception=False)
        if token is not None:
            client.credentials(HTTP_AUTHORIZATION="Token " + token)
        response = client.get(f"/fixture/{case.case_id}/{pk}/", follow=False)
        try:
            # Read only fixture-generated content, never export body or token.
            raw = b"".join(response.streaming_content) if response.streaming else response.content
            marker = MARKER.encode("ascii") in raw
            if response.status_code == 200:
                if case.control is Control.CACHE:
                    if not (
                        response.streaming and raw == MARKER.encode("ascii")
                        and response.get("Content-Disposition") == 'attachment; filename="fixture.txt"'
                        and response.get("Content-Type") == "application/octet-stream"
                    ):
                        return Response(500)
                elif response.json() != {"marker": MARKER}:
                    return Response(500)
            return Response(response.status_code, marker, response.get("Cache-Control", ""))
        finally:
            response.close()

    def probe(case: FixtureCase, credentials: dict, pk: int) -> ProbeObservation:
        authorized = "administrator" if case.control is Control.ADMIN else "owner"
        baseline = ask(case, credentials[authorized], pk)
        if case.control is Control.CACHE:
            from magi_sec.domain.models import EvidenceDirection
            allowed = baseline.status == 200 and baseline.marker
            directives = {item.strip().lower() for item in baseline.cache_control.split(",")}
            no_store = "no-store" in directives
            return ProbeObservation(
                allowed, "no-store-present" if no_store else "no-store-absent",
                (EvidenceDirection.REFUTES if no_store else EvidenceDirection.SUPPORTS) if allowed else None,
            )
        if case.control is Control.AUTHENTICATED:
            # A random unknown token must also fail authentication. This is a
            # sanity check of the actual DRF backend, not a credential attack.
            invalid = ask(case, secrets.token_hex(20), pk)
            if invalid.status not in (401, 403) or invalid.marker:
                return ProbeObservation(False, "unexpected-response", None)
        actor = {
            Control.AUTHENTICATED: None, Control.ACTIVE: "inactive-membership",
            Control.OWNER: "peer", Control.TENANT: "outside", Control.ADMIN: "owner",
        }[case.control]
        return _access_probe(baseline, ask(case, credentials[actor] if actor else None, pk))

    observations = {case.case_id: [] for case in DJANGO_CORPUS.cases}
    try:
        for _ in range(2):
            # Fresh synthetic rows and tokens per pass. All writes occur only
            # in this private database and roll back after the read probes.
            with transaction.atomic():
                credentials, pk = seed()
                for case in DJANGO_CORPUS.cases:
                    observed = probe(case, credentials, pk)
                    observations[case.case_id].append({
                        "baseline_ok": observed.baseline_ok, "boundary": observed.boundary,
                    })
                transaction.set_rollback(True)
    finally:
        connection.close()

    return {
        "schema_version": WORKER_SCHEMA,
        "runtime": {"django": django.get_version(), "drf": rest_framework.VERSION,
                    "python": platform.python_version(), "sqlite": sqlite3.sqlite_version},
        "results": [{"case_id": case.case_id, "observations": observations[case.case_id]}
                    for case in DJANGO_CORPUS.cases],
    }


def main() -> int:
    try:
        result = _execute()
    except Exception:
        # Do not print traceback, credentials, query parameters or response.
        return 2
    print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
    return 0
