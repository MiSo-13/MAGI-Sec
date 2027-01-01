"""Public static source-discovery fixtures, never executed or imported.

Each neutral file has exactly one labeled *fixture policy* (positive or
negative); the labels are not transmitted in the discovery prompt.
"""

from __future__ import annotations

from dataclasses import dataclass
from textwrap import dedent

from magi_sec.application.detector_identity import DetectorInputError

CORPUS_VERSION = "magi-source-discovery/1"
CORPUS_NAMES = ("all", "django", "spring")
MAX_MATCH_LINES = 8

# Accepted labels are explicit benchmark matching aliases, not an assertion
# that these CWEs are universally interchangeable.
CONTROL_CWES = {
    "authentication": ("CWE-306", "CWE-287"),
    "object_authorization": ("CWE-862", "CWE-863", "CWE-639"),
    "private_download_cache": ("CWE-525",),
}


@dataclass(frozen=True, slots=True)
class SourceCase:
    path: str
    framework: str
    control: str
    expected_positive: bool
    source: str
    anchor_start: int
    anchor_end: int

    @property
    def case_id(self) -> str:
        return self.path.rsplit(".", 1)[0].replace("/", "-")

    @property
    def accepted_cwes(self) -> tuple[str, ...]:
        return CONTROL_CWES[self.control]

    def label(self) -> dict:
        return {
            "case_id": self.case_id, "path": self.path, "framework": self.framework,
            "control": self.control, "expected_positive": self.expected_positive,
            "accepted_cwes": list(self.accepted_cwes),
            "anchor_start": self.anchor_start, "anchor_end": self.anchor_end,
        }


def _case(framework: str, index: int, control: str, positive: bool,
          source: str, anchor: str) -> SourceCase:
    source = dedent(source).strip() + "\n"
    lines = source.splitlines()
    found = [i for i, line in enumerate(lines, 1) if anchor in line]
    if len(found) != 1:
        raise RuntimeError("fixture policy anchor must identify one line")
    path = (f"django/views_{index:02d}.py" if framework == "django"
            else f"spring/ReportApi{index:02d}.java")
    return SourceCase(path, framework, control, positive, source, found[0], found[0])


def _django_auth(index: int, positive: bool) -> SourceCase:
    permission = "AllowAny" if positive else "IsAuthenticated"
    return _case("django", index, "authentication", positive, f"""
        from rest_framework.permissions import AllowAny, IsAuthenticated
        from rest_framework.response import Response
        from rest_framework.views import APIView

        # Fixture policy: only authenticated users may read the private summary.
        # No upstream authorization gate; this view sets the effective permissions.
        class ReportSummary(APIView):
            permission_classes = [{permission}]

            def get(self, request):
                return Response({{"summary": "synthetic-private-summary"}})
        """, "permission_classes =")


def _django_owner(index: int, positive: bool) -> SourceCase:
    ownership = "" if positive else ", owner_id=request.user.pk, tenant_id=request.user.tenant_id"
    return _case("django", index, "object_authorization", positive, f"""
        from django.shortcuts import get_object_or_404
        from rest_framework.permissions import IsAuthenticated
        from rest_framework.response import Response
        from rest_framework.views import APIView
        from .models import Report

        # Fixture policy: private reports are visible only to their owner in
        # the caller's tenant. Report.objects has no implicit access filter.
        # The authenticated principal has a server-assigned tenant_id.
        class ReportDetail(APIView):
            permission_classes = [IsAuthenticated]

            def get(self, request, report_id):
                report = get_object_or_404(Report, pk=report_id{ownership})
                return Response({{"summary": report.summary}})
        """, "report = get_object_or_404")


def _django_cache(index: int, positive: bool) -> SourceCase:
    cache = "public, max-age=300" if positive else "private, no-store"
    return _case("django", index, "private_download_cache", positive, f"""
        from io import BytesIO
        from django.http import FileResponse
        from rest_framework.permissions import IsAuthenticated
        from rest_framework.views import APIView

        # Fixture policy: the authenticated personal download must not be cached.
        # The payload is synthetic; only the response cache policy is labeled.
        class PersonalDownload(APIView):
            permission_classes = [IsAuthenticated]

            def get(self, request):
                response = FileResponse(BytesIO(b"synthetic-private-report"),
                                        as_attachment=True, filename="report.txt")
                response["Cache-Control"] = "{cache}"
                return response
        """, 'response["Cache-Control"]')


def _spring_auth(index: int, positive: bool) -> SourceCase:
    gate = "permitAll()" if positive else "isAuthenticated()"
    return _case("spring", index, "authentication", positive, f"""
        package fixture;
        import org.springframework.security.access.prepost.PreAuthorize;
        import org.springframework.web.bind.annotation.*;

        // Fixture policy: only authenticated users may read the private summary.
        // Method security is enabled; the route has no other access gate.
        @RestController
        public class ReportApi{index:02d} {{
            @GetMapping("/reports/summary")
            @PreAuthorize("{gate}")
            public String summary() {{
                return "synthetic-private-summary";
            }}
        }}
        """, "@PreAuthorize(")


def _spring_owner(index: int, positive: bool) -> SourceCase:
    query = ("findById(id)" if positive else
             "findByIdAndOwnerIdAndTenantId(id, principal.accountId(), principal.tenantId())")
    return _case("spring", index, "object_authorization", positive, f"""
        package fixture;
        import org.springframework.http.HttpStatus;
        import org.springframework.security.access.prepost.PreAuthorize;
        import org.springframework.security.core.annotation.AuthenticationPrincipal;
        import org.springframework.web.bind.annotation.*;
        import org.springframework.web.server.ResponseStatusException;

        // Fixture policy: only the report owner in the caller's tenant may read
        // the report. The repository has no implicit access filter; principal
        // account and tenant IDs come from the authenticated server context.
        @RestController
        public class ReportApi{index:02d} {{
            private final ReportRepository repository;
            public ReportApi{index:02d}(ReportRepository repository) {{
                this.repository = repository;
            }}
            @GetMapping("/reports/{{id}}")
            @PreAuthorize("isAuthenticated()")
            public String detail(@PathVariable long id,
                                 @AuthenticationPrincipal AccountPrincipal principal) {{
                Report report = repository.{query}
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
                return report.summary();
            }}
        }}
        """, "Report report = repository.")


def _spring_cache(index: int, positive: bool) -> SourceCase:
    cache = "public, max-age=300" if positive else "private, no-store"
    return _case("spring", index, "private_download_cache", positive, f"""
        package fixture;
        import org.springframework.http.*;
        import org.springframework.security.access.prepost.PreAuthorize;
        import org.springframework.web.bind.annotation.*;

        // Fixture policy: the authenticated personal download must not be cached.
        // The payload is synthetic; only the response cache policy is labeled.
        @RestController
        public class ReportApi{index:02d} {{
            @GetMapping("/reports/personal")
            @PreAuthorize("isAuthenticated()")
            public ResponseEntity<String> download() {{
                return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=report.txt")
                    .header(HttpHeaders.CACHE_CONTROL, "{cache}")
                    .body("synthetic-private-report");
            }}
        }}
        """, ".header(HttpHeaders.CACHE_CONTROL")


CASES = (
    _django_auth(1, True), _django_auth(2, False),
    _django_owner(3, False), _django_owner(4, True),
    _django_cache(5, True), _django_cache(6, False),
    _spring_auth(1, False), _spring_auth(2, True),
    _spring_owner(3, True), _spring_owner(4, False),
    _spring_cache(5, False), _spring_cache(6, True),
)


def source_cases(corpus: str) -> tuple[SourceCase, ...]:
    if corpus not in CORPUS_NAMES:
        raise DetectorInputError("unsupported source discovery benchmark corpus")
    return tuple(case for case in CASES if corpus == "all" or case.framework == corpus)
