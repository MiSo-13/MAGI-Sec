"""Private, bounded hosted assessment checkpoints (POSIX local filesystem).

Only validated votes and harness-generated session identifiers are retained.
Durable in-flight markers expose the provider-call crash window; never claim
exactly-once remote execution. Resume is a new explicitly approved invocation.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextlib import contextmanager
import hmac
import json
import os
from pathlib import Path
import re
import stat
import tempfile

from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.execution import Client, ParticipantConfig
from magi_sec.application.review import ReviewRequest
from magi_sec.application.recovery import incomplete_role_action
from magi_sec.domain.consensus import POLICY_VERSION
from magi_sec.domain.models import AssessmentState, ParticipantAssessment, ParticipantRole, Verdict

from .artifact_codec import canonical_json, keyed_digest, read_assessment_document

SCHEMA = "magi-assessment-checkpoint/1"
MAX_ATTEMPTS = 3
MAX_BYTES = 12 * 1024 * 1024
STATE_FILE = "state.json"
LOCK_FILE = "lock"


def _error() -> DetectorInputError:
    return DetectorInputError("invalid, changed, or incompatible assessment checkpoint")


def _seal(key: bytes, data: dict) -> str:
    return keyed_digest(key, b"assessment-checkpoint-state/1", canonical_json(data))


def _pairs(items):
    result = {}
    for name, value in items:
        if name in result:
            raise _error()
        result[name] = value
    return result


def _private(path: Path, mode_check) -> None:
    info = path.lstat()
    if not mode_check(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
        raise DetectorInputError("checkpoint must be a private operator-owned directory and files")


def _local_support():
    try:
        import fcntl
    except ImportError as exc:
        raise DetectorInputError("assessment checkpoint requires POSIX local filesystem locking") from exc
    return fcntl


def check_location(path: Path, run_dir: Path, *, resume: bool) -> None:
    """Do not put checkpoint data inside the prepared assessment bundle."""
    _local_support()
    if path.resolve().is_relative_to(run_dir.resolve()):
        raise DetectorInputError("checkpoint directory must be outside the prepared assessment")
    if resume:
        _private(path, stat.S_ISDIR)
    elif os.path.lexists(path) or not path.parent.is_dir():
        raise DetectorInputError("new checkpoint directory must not exist; use explicit resume")


class AssessmentCheckpoint:
    def __init__(self, path: Path, key: bytes, preview: dict,
                 requests: Sequence[ReviewRequest], executables: Mapping[Client, str | None]):
        self.path = path
        self.key = key
        self.requests = {request.candidate.candidate_id: request for request in requests}
        self.selected = tuple(preview["candidate_ids"])
        self.binding = keyed_digest(key, b"assessment-checkpoint-binding/1", canonical_json({
            "execution_plan": preview, "consensus_policy": POLICY_VERSION,
            "requested_executables": {client.value: executables.get(client) for client in Client},
        }))
        self.data = {
            "schema_version": SCHEMA, "execution_hmac_sha256": self.binding,
            "entries": {
                ident: {role.value: {"attempts": 0, "state": "PENDING",
                                    "run_id": None, "verdict": None, "evidence_ids": []}
                        for role in ParticipantRole}
                for ident in self.selected
            },
        }

    @property
    def seal(self) -> str:
        return _seal(self.key, self.data)

    def _load(self) -> None:
        state_path = self.path / STATE_FILE
        _private(state_path, stat.S_ISREG)
        raw = read_assessment_document(state_path, MAX_BYTES)
        doc = json.loads(raw, object_pairs_hook=_pairs)
        if not isinstance(doc, dict) or set(doc) != {*self.data, "checkpoint_hmac_sha256"}:
            raise _error()
        seal = doc.pop("checkpoint_hmac_sha256")
        if (not isinstance(seal, str) or not hmac.compare_digest(seal, _seal(self.key, doc))
                or doc["schema_version"] != SCHEMA or doc["execution_hmac_sha256"] != self.binding):
            raise _error()
        entries = doc["entries"]
        if not isinstance(entries, dict) or set(entries) != set(self.selected):
            raise _error()
        for ident, roles in entries.items():
            if not isinstance(roles, dict) or set(roles) != {role.value for role in ParticipantRole}:
                raise _error()
            evidence = {record.evidence_id for record in self.requests[ident].observations}
            for role, entry in roles.items():
                if not isinstance(entry, dict) or set(entry) != {
                    "attempts", "state", "run_id", "verdict", "evidence_ids",
                }:
                    raise _error()
                count, state, run_id = entry["attempts"], entry["state"], entry["run_id"]
                refs = entry["evidence_ids"]
                if (type(count) is not int or not 0 <= count <= MAX_ATTEMPTS
                        or not isinstance(state, str)
                        or state not in {"PENDING", "IN_FLIGHT", *[s.value for s in AssessmentState]}
                        or (count == 0) != (state == "PENDING")
                        or (count == 0 and run_id is not None)
                        or (count > 0 and (not isinstance(run_id, str)
                            or not re.fullmatch(re.escape(role) + r"-[0-9a-f]{32}", run_id)))
                        or not isinstance(refs, list)
                        or any(not isinstance(ref, str) or ref not in evidence for ref in refs)
                        or len(refs) != len(set(refs))):
                    raise _error()
                if state == AssessmentState.COMPLETED.value:
                    if not isinstance(entry["verdict"], str):
                        raise _error()
                    Verdict(entry["verdict"])
                elif entry["verdict"] is not None or refs:
                    raise _error()
        self.data = doc

    def _save(self) -> None:
        raw = canonical_json({**self.data, "checkpoint_hmac_sha256": self.seal})
        if len(raw) > MAX_BYTES:
            raise _error()
        fd, name = tempfile.mkstemp(prefix=".state-", dir=self.path)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.path / STATE_FILE)
            directory = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(name):
                os.unlink(name)

    @contextmanager
    def open(self, *, resume: bool, dry_run: bool, approved: str | None = None):
        """Lock through report collection; dry-run never creates a checkpoint."""
        fcntl = _local_support()
        if not resume:
            if approved is not None or os.path.lexists(self.path) or not self.path.parent.is_dir():
                raise _error()
            if dry_run:
                yield self
                return
            self.path.mkdir(mode=0o700)
            parent = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        _private(self.path, stat.S_ISDIR)
        lock_path = self.path / LOCK_FILE
        if resume:
            _private(lock_path, stat.S_ISREG)
        flags = os.O_RDONLY if dry_run else os.O_RDWR
        if not resume:
            flags |= os.O_CREAT | os.O_EXCL
        fd = os.open(lock_path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
                raise _error()
            try:
                fcntl.flock(fd, (fcntl.LOCK_SH if dry_run else fcntl.LOCK_EX) | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise DetectorInputError("assessment checkpoint is in use") from exc
            if resume:
                self._load()
                if (dry_run and approved is not None) or (not dry_run and approved != self.seal):
                    raise DetectorInputError("exact checkpoint seal approval from a resume dry run is required")
            else:
                self._save()
            yield self
        finally:
            os.close(fd)

    def _entry(self, request: ReviewRequest, role: ParticipantRole) -> dict:
        return self.data["entries"][request.candidate.candidate_id][role.value]

    def reuse(self, request: ReviewRequest, role: ParticipantRole,
              config: ParticipantConfig) -> ParticipantAssessment | None:
        entry = self._entry(request, role)
        if entry["state"] != AssessmentState.COMPLETED.value:
            return None
        return ParticipantAssessment(
            scope_id=request.candidate.scope_id, candidate_id=request.candidate.candidate_id,
            round_id=request.round_id, role=role, run_id=entry["run_id"],
            state=AssessmentState.COMPLETED, verdict=Verdict(entry["verdict"]),
            rationale="Previously validated checkpoint result; original rationale not retained.",
            evidence_ids=tuple(entry["evidence_ids"]), provider=config.client.value,
        )

    def can_dispatch(self, request: ReviewRequest, role: ParticipantRole) -> bool:
        entry = self._entry(request, role)
        return entry["state"] != AssessmentState.COMPLETED.value and entry["attempts"] < MAX_ATTEMPTS

    def begin(self, request: ReviewRequest, role: ParticipantRole, run_id: str) -> None:
        if not self.can_dispatch(request, role):
            raise _error()
        entry = self._entry(request, role)
        entry.update(attempts=entry["attempts"] + 1, state="IN_FLIGHT",
                     run_id=run_id, verdict=None, evidence_ids=[])
        self._save()

    def finish(self, request: ReviewRequest, assessment: ParticipantAssessment) -> None:
        entry = self._entry(request, assessment.role)
        if entry["state"] != "IN_FLIGHT" or entry["run_id"] != assessment.run_id:
            raise _error()
        entry.update(state=assessment.state.value,
                     verdict=assessment.verdict.value if assessment.verdict is not None else None,
                     evidence_ids=list(assessment.evidence_ids))
        self._save()

    def summary(self) -> dict:
        entries = [entry for roles in self.data["entries"].values() for entry in roles.values()]
        completed = sum(e["state"] == AssessmentState.COMPLETED.value for e in entries)
        remaining = [e for e in entries if e["state"] != AssessmentState.COMPLETED.value]
        return {
            "schema_version": SCHEMA, "checkpoint_hmac_sha256": self.seal,
            "completed_roles": completed, "remaining_roles": len(remaining),
            "retryable_roles": sum(e["attempts"] < MAX_ATTEMPTS for e in remaining),
            "exhausted_roles": sum(e["attempts"] >= MAX_ATTEMPTS for e in remaining),
            "in_flight_roles": sum(e["state"] == "IN_FLIGHT" for e in remaining),
            "total_attempts": sum(e["attempts"] for e in entries),
            "max_attempts_per_role": MAX_ATTEMPTS,
        }


    def recovery_preview(self) -> dict:
        """Read-only attempt inventory for the already verified, locked checkpoint.

        Omit fully complete candidates and all verdict/evidence/run details.
        This is a projection of authenticated state, not a new approval or
        a promise of provider invocation count, billing, or successful execution.
        """
        summary = self.summary()
        incomplete = []
        for ident in self.selected:
            completed_roles = []
            remaining_roles = []
            for role in ParticipantRole:
                entry = self.data["entries"][ident][role.value]
                state, attempts = entry["state"], entry["attempts"]
                if state == AssessmentState.COMPLETED.value:
                    completed_roles.append(role.value)
                    continue
                eligible = self.can_dispatch(self.requests[ident], role)
                if not eligible:
                    action = "ATTEMPT_LIMIT_REACHED"
                elif state == "IN_FLIGHT":
                    action = "REVIEW_POSSIBLE_PREVIOUS_CHARGE"
                elif state == "PENDING":
                    action = "FIRST_ATTEMPT_AFTER_APPROVAL"
                else:
                    action = incomplete_role_action(AssessmentState(state))
                remaining_roles.append({
                    "role": role.value,
                    "state": state,
                    "attempts_used": attempts,
                    "attempts_remaining": MAX_ATTEMPTS - attempts,
                    "eligible_next_invocation": eligible,
                    "previous_call_outcome_uncertain": state == "IN_FLIGHT",
                    "next_action": action,
                })
            if remaining_roles:
                incomplete.append({"candidate_id": ident, "completed_roles_to_reuse": completed_roles,
                                   "remaining_roles": remaining_roles})
        if not summary["remaining_roles"]:
            next_action = "REGENERATE_REPORT_AFTER_APPROVAL"
        elif not summary["retryable_roles"]:
            next_action = "INSPECT_EXHAUSTED_ROLES_NO_NEW_DISPATCH"
        elif summary["in_flight_roles"]:
            next_action = "REVIEW_IN_FLIGHT_COST_AND_OBTAIN_APPROVAL"
        else:
            next_action = "REVIEW_REMAINING_ROLES_AND_OBTAIN_APPROVAL"
        return {
            "max_new_session_attempts": summary["retryable_roles"],
            "completed_roles_to_reuse": summary["completed_roles"],
            "fully_completed_candidates": len(self.selected) - len(incomplete),
            "incomplete_candidates": incomplete,
            "in_flight_roles_with_uncertain_outcome": summary["in_flight_roles"],
            "fresh_approval_required": True,
            "provider_sessions_started": 0,
            "billing_limit_enforced": False,
            "next_action": next_action,
        }
