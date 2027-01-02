"""Compare an anchored report's selected source bytes with an explicit local Git HEAD.

The operator must trust the checkout and Git executable. This is a bounded
local object query, not a Git sandbox, whole-checkout cleanliness assertion,
or attestation that a reviewer actually consumed the captured source bytes.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import sys
import time

from magi_sec.application.detector_identity import DetectorInputError, safe_label

from .artifact_codec import canonical_json, keyed_digest
from .artifact_scope import ArtifactScope
from .assessment_compare import load_snapshot, match_prepared_snapshot, participant_metadata
from .assessment_workspace import load_prepared_assessment
from .process import bounded_process
from .source_snapshot import (
    SnapshotFile, _NameLookup, _parse_snapshot, _root_directory, _directory_flags, verify_source_snapshot,
)

REVISION_SCHEMA = "magi-assessment-revision/1"
DEFAULT_GIT = Path("/usr/bin/git")
MAX_GIT_SECONDS = 15
MAX_GIT_OUTPUT = 128 * 1024
_OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")


class _Git:
    def __init__(self, root: Path, executable: Path) -> None:
        # Snapshot portability does not extend the existing Git subprocess boundary.
        if sys.platform != "linux":
            raise DetectorInputError("revision check requires Linux")
        # Standard local repository only: no .git redirect file or symlink.
        with _root_directory(root, _NameLookup()) as fd:
            git_fd = os.open(".git", _directory_flags(), dir_fd=fd)
            os.close(git_fd)
        if not executable.is_absolute() or not executable.is_file() or not os.access(executable, os.X_OK):
            raise DetectorInputError("revision check requires an explicitly trusted absolute Git executable")
        self.root = root.absolute()
        self.argv = [
            str(executable), "--no-replace-objects", "--literal-pathspecs",
            f"--git-dir={self.root / '.git'}", f"--work-tree={self.root}",
            "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
            "-c", "protocol.allow=never",
        ]
        # No inherited credentials, per-user Git aliases/config, custom object
        # directories, shell variables or optional locking. No fetch/protocols.
        self.env = {
            "PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_ATTR_NOSYSTEM": "1", "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "",
            "GIT_PROTOCOL_FROM_USER": "0", "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0", "GIT_PAGER": "cat",
        }
        self.deadline = time.monotonic() + MAX_GIT_SECONDS

    def query(self, *args: str) -> bytes:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise DetectorInputError("revision check Git time budget exceeded")
        result = bounded_process(self.argv + list(args), stdin=b"", env=self.env,
                                 timeout=remaining, max_output=MAX_GIT_OUTPUT, cwd=self.root)
        if result.error is not None or result.returncode != 0:
            raise DetectorInputError("revision check Git object query failed")
        return result.stdout

    def head(self) -> str:
        try:
            value = self.query("rev-parse", "--verify", "HEAD").decode("ascii").strip()
        except UnicodeError as exc:
            raise DetectorInputError("invalid Git HEAD response") from exc
        if not _OID.fullmatch(value):
            raise DetectorInputError("invalid Git HEAD response")
        return value

    def tree(self, commit: str, paths: tuple[str, ...]) -> dict[str, tuple[str, str, str]]:
        if self.query("cat-file", "-t", commit) != b"commit\n":
            raise DetectorInputError("revision check requires a commit object")
        raw = self.query("ls-tree", "-z", "--full-tree", commit, "--", *paths)
        if raw and not raw.endswith(b"\0"):
            raise DetectorInputError("invalid Git tree inventory")
        expected = set(paths)
        entries = {}
        for row in raw.split(b"\0")[:-1]:
            try:
                metadata, name = row.split(b"\t", 1)
                mode, kind, oid = metadata.decode("ascii").split(" ")
                path = name.decode("utf-8")
            except (UnicodeError, ValueError) as exc:
                raise DetectorInputError("invalid Git tree inventory") from exc
            if (path not in expected or path in entries or not _OID.fullmatch(oid)
                    or len(oid) != len(commit)):
                raise DetectorInputError("unexpected Git tree inventory")
            entries[path] = (mode, kind, oid)
        return entries


def _blob_id(raw: bytes, commit: str) -> str:
    data = b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw
    # Match Git's object format, not a new independent cryptographic proof.
    return (hashlib.sha1(data, usedforsecurity=False) if len(commit) == 40
            else hashlib.sha256(data)).hexdigest()


def check_assessment_revision(
    run_dir: Path, report_path: Path, source_id: str, raw_snapshot: bytes,
    root: Path, scope: ArtifactScope, commit: str, key: bytes, *,
    executable: Path = DEFAULT_GIT,
) -> dict:
    if not isinstance(commit, str) or not _OID.fullmatch(commit):
        raise DetectorInputError("revision check requires a full lowercase Git commit object ID")
    source_id = safe_label(source_id)
    prepared = load_prepared_assessment(run_dir, key)
    report = load_snapshot(report_path, key)
    match_prepared_snapshot(report, prepared)
    for finding in report.findings.values():
        participant_metadata(finding)
    source = prepared.sources.get(source_id, {})
    context = prepared.source_contexts.get(source_id, {})
    snapshot = _parse_snapshot(raw_snapshot, scope, key)
    if (source.get("tool") != "source-review"
            or context.get("source_snapshot_hmac_sha256") != snapshot.snapshot_hmac_sha256):
        raise DetectorInputError("revision check requires the original snapshot of an anchored source-review source")

    git = _Git(root, executable)
    before = git.head()
    counts = {"matched": 0, "content_mismatch": 0, "not_in_commit": 0, "not_regular_blob": 0}
    if before != commit:
        state = "HEAD_MISMATCH"
    else:
        entries = git.tree(commit, tuple(file.path for file in snapshot.files))

        def compare(file: SnapshotFile, raw: bytes) -> None:
            entry = entries.get(file.path)
            if entry is None:
                counts["not_in_commit"] += 1
            elif entry[0] not in ("100644", "100755") or entry[1] != "blob":
                counts["not_regular_blob"] += 1
            elif entry[2] != _blob_id(raw, commit):
                counts["content_mismatch"] += 1
            else:
                counts["matched"] += 1

        verify_source_snapshot(raw_snapshot, root, scope, key, on_verified_file=compare)
        after = git.head()
        if after != before:
            state = "HEAD_CHANGED_DURING_CHECK"
        elif counts["matched"] != len(snapshot.files):
            state = "SELECTED_BYTES_MISMATCH"
        else:
            state = "SELECTED_BYTES_MATCH"

    result = {
        "schema_version": REVISION_SCHEMA, "assessment_id": report.report["assessment_id"],
        "round_id": report.report["round_id"], "source_id": source_id,
        "manifest_hmac_sha256": report.report["manifest_hmac_sha256"],
        "report_hmac_sha256": report.report["report_hmac_sha256"],
        "source_snapshot_hmac_sha256": snapshot.snapshot_hmac_sha256,
        "commit": commit, "revision_state": state,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "current_snapshot_bytes_verified": state != "HEAD_MISMATCH",
        "selected_file_count": len(snapshot.files), "file_counts": counts,
        "source_state": source["state"], "report_has_warnings": report.report["has_warnings"],
        "coverage": "NOT_ATTESTED", "provenance_verified": False,
        "worktree_clean_attested": False, "review_source_use_attested": False,
        "has_warnings": state != "SELECTED_BYTES_MATCH" or report.report["has_warnings"],
    }
    result["revision_hmac_sha256"] = keyed_digest(key, REVISION_SCHEMA.encode(), canonical_json(result))
    return result
