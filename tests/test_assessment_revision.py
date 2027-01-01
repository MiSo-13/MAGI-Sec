"""Local synthetic Git repositories and authenticated source snapshot deltas."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.artifact_codec import canonical_json, keyed_digest
from magi_sec.adapters.artifact_scope import parse_artifact_scope
from magi_sec.adapters.assessment_revision import DEFAULT_GIT, REVISION_SCHEMA
from magi_sec.adapters.assessment_workspace import collect_assessment
from magi_sec.adapters.source_snapshot import create_source_snapshot, encode_snapshot
from magi_sec.adapters.source_snapshot_delta import DELTA_SCHEMA, compare_source_snapshots
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.cli import main
from magi_sec.domain.models import ParticipantRole

KEY = bytes(range(32))
SOURCE = "src/example.py"
OTHER = "src/다른 파일.py"
THIRD = "src/third.py"
EXAMPLE = Path(__file__).resolve().parents[1] / "examples/source-review"


@unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux source inventory")
class SnapshotDeltaTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.project = self.root / "project"
        (self.project / "src").mkdir(parents=True)
        for path in (SOURCE, OTHER, THIRD):
            (self.project / path).write_bytes(b"PRIVATE-SYNTHETIC\n")
        self.scope_path = self.root / "scope.json"
        self.scope_path.write_bytes((EXAMPLE / "scope.json").read_bytes())
        self.scope = parse_artifact_scope(self.scope_path.read_bytes(), "source")

    def capture(self, name, paths):
        path = self.root / name
        path.write_bytes(encode_snapshot(create_source_snapshot(self.project, paths, self.scope, KEY)))
        return path

    def invoke(self, args, *, key=KEY):
        out, err = StringIO(), StringIO()
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": key.hex()}), redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, json.loads(out.getvalue()) if out.getvalue() else None, err.getvalue()

    def test_compare_changed_and_selection_changes_without_reading_project(self):
        old = self.capture("old.json", (SOURCE, OTHER))
        (self.project / SOURCE).write_bytes(b"new synthetic\n")
        new = self.capture("new.json", (SOURCE, THIRD))
        output = self.root / "delta.json"
        args = ["source-snapshot-compare", "--baseline", str(old), "--current", str(new),
                "--scope", str(self.scope_path), "--output", str(output)]
        with patch("magi_sec.adapters.source_snapshot._root_directory", side_effect=AssertionError("source read")), \
                patch("subprocess.Popen", side_effect=AssertionError("subprocess")):
            code, summary, err = self.invoke(args)
        self.assertEqual(code, 3, err)
        self.assertEqual(summary["counts"], {"changed": 1, "unchanged": 0,
                         "added_to_selection": 1, "removed_from_selection": 1})
        self.assertFalse(summary["previous_votes_reusable"])
        self.assertFalse(summary["current_bytes_verified"])
        self.assertNotIn("paths", summary)
        self.assertNotIn(SOURCE, json.dumps(summary))
        details = json.loads(output.read_bytes())
        self.assertEqual(details["paths"]["changed"], [SOURCE])
        self.assertEqual(details["paths"]["added_to_selection"], [THIRD])
        self.assertEqual(details["paths"]["removed_from_selection"], [OTHER])
        seal = details.pop("delta_hmac_sha256")
        self.assertEqual(seal, keyed_digest(KEY, DELTA_SCHEMA.encode(), canonical_json(details)))
        self.assertNotIn("PRIVATE-SYNTHETIC", json.dumps(details))
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        before = output.read_bytes()
        self.assertEqual(self.invoke(args)[0], 2)
        self.assertEqual(output.read_bytes(), before)

    def test_same_selection_changed_and_unchanged(self):
        old = self.capture("old.json", (SOURCE, OTHER))
        (self.project / SOURCE).write_bytes(b"new synthetic\n")
        new = self.capture("new.json", (SOURCE, OTHER))
        summary, _ = compare_source_snapshots(old.read_bytes(), new.read_bytes(), self.scope, KEY)
        self.assertTrue(summary["same_selection"])
        self.assertFalse(summary["has_warnings"])
        self.assertEqual(summary["counts"]["changed"], 1)
        self.assertEqual(summary["counts"]["unchanged"], 1)
        self.assertEqual(summary["coverage"], "NOT_ATTESTED")

    def test_reject_tamper_wrong_key_and_scope(self):
        old = self.capture("old.json", (SOURCE,))
        raw = old.read_bytes()
        changed = json.loads(raw)
        changed["files"][0]["size"] += 1
        for args in ((raw, json.dumps(changed).encode(), self.scope, KEY),
                     (raw, raw, self.scope, b"x" * 32)):
            with self.assertRaises(DetectorInputError):
                compare_source_snapshots(*args)
        other_scope = json.loads(self.scope_path.read_bytes())
        other_scope["authorization_ref"] = "OTHER-APPROVAL"
        with self.assertRaises(DetectorInputError):
            compare_source_snapshots(raw, raw, parse_artifact_scope(json.dumps(other_scope).encode(), "source"), KEY)


@unittest.skipUnless(sys.platform.startswith("linux") and DEFAULT_GIT.is_file(),
                     "requires Linux and trusted system Git")
class RevisionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.project = self.root / "project"
        (self.project / "src").mkdir(parents=True)
        (self.project / SOURCE).write_bytes(b"# PRIVATE-SELECTED-SOURCE\nline2\nline3\n")
        (self.project / OTHER).write_bytes(b"PRIVATE-OTHER-SOURCE\n")
        self.git("init", "-q", "--object-format=sha1")
        self.git("add", "--", SOURCE, OTHER)
        self.git("commit", "-qm", "synthetic baseline")
        self.commit = self.git("rev-parse", "HEAD").decode().strip()
        self.scope_path = self.root / "scope.json"
        self.scope_path.write_bytes((EXAMPLE / "scope.json").read_bytes())
        self.scope = parse_artifact_scope(self.scope_path.read_bytes(), "source")
        self.snapshot = self.root / "snapshot.json"
        self.bundle = self.root / "round"
        self.report = self.root / "report.json"

    def git(self, *args):
        environment = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
                       "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                       "GIT_AUTHOR_NAME": "MAGI fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
                       "GIT_COMMITTER_NAME": "MAGI fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
                       "GIT_ALLOW_PROTOCOL": ""}
        return subprocess.run([str(DEFAULT_GIT), *args], cwd=self.project, env=environment,
                              capture_output=True, check=True, timeout=10).stdout

    def invoke(self, args, *, key=KEY):
        out, err = StringIO(), StringIO()
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": key.hex()}), redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, json.loads(out.getvalue()) if out.getvalue() else None, err.getvalue()

    def prepare(self, paths=(SOURCE, OTHER), *, complete=True, anchored=True):
        self.snapshot.write_bytes(encode_snapshot(create_source_snapshot(self.project, paths, self.scope, KEY)))
        proposals = self.root / "proposals.json"
        proposals.write_text(json.dumps({"schema_version": "magi-source-candidates/1", "state": "COMPLETED",
                          "candidates": [{"path": SOURCE, "start_line": 1, "end_line": 2,
                                          "cwe_id": "CWE-862", "severity": "medium"}]}))
        args = ["assessment-prepare", "--tool", "source-review", "--assessment-id", "local-review",
                "--round-id", "round-1", "--source-id", "code", "--input", str(proposals),
                "--scope", str(self.scope_path), "--engine-version", "synthetic",
                "--rules-version", "fixture", "--observed-at", "2026-01-01T00:00:00Z",
                "--output-dir", str(self.bundle)]
        if anchored:
            args += ["--source-snapshot", str(self.snapshot), "--snapshot-root", str(self.project)]
        code, manifest, err = self.invoke(args)
        self.assertIn(code, (0, 3), err)
        if complete:
            for entry in manifest["requests"]:
                ident = entry["candidate_id"]
                req = json.loads((self.bundle / "requests" / (ident + ".json")).read_bytes())
                for role in ParticipantRole:
                    vote = {"schema_version": "magi-participant-verdict/1", "scope_id": req["scope_id"],
                            "candidate_id": ident, "round_id": req["round_id"], "role": role.value,
                            "run_id": "synthetic-" + role.value, "verdict": "NOT_DETECTED",
                            "evidence_ids": [row["evidence_id"] for row in req["observations"]],
                            "rationale": "Synthetic review", "checks_attempted": [], "limitations": []}
                    (self.bundle / "verdicts" / role.value / (ident + ".json")).write_text(json.dumps(vote))
        self.report.write_text(json.dumps(collect_assessment(self.bundle, KEY)))

    def args(self, commit=None):
        return ["assessment-revision-check", "--run-dir", str(self.bundle), "--report", str(self.report),
                "--source-id", "code", "--snapshot", str(self.snapshot), "--scope", str(self.scope_path),
                "--project-root", str(self.project), "--commit", commit or self.commit]

    def test_real_git_matches_only_selected_bytes_and_preserves_existing_report(self):
        self.prepare(paths=(SOURCE,))
        # Dirty and untracked outside selection must not be treated as a clean project.
        (self.project / OTHER).write_bytes(b"unreviewed changed source")
        (self.project / THIRD).write_bytes(b"unreviewed untracked source")
        before_report = self.report.read_bytes()
        before_status = self.git("status", "--porcelain")
        receipt = self.root / "receipt.json"
        with patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter") as model:
            code, result, err = self.invoke(self.args() + ["--output", str(receipt)])
            model.assert_not_called()
        self.assertEqual(code, 0, err)
        self.assertEqual(result["revision_state"], "SELECTED_BYTES_MATCH")
        self.assertEqual(result["file_counts"]["matched"], 1)
        self.assertFalse(result["worktree_clean_attested"])
        self.assertFalse(result["review_source_use_attested"])
        self.assertFalse(result["provenance_verified"])
        self.assertFalse(result["report_has_warnings"])
        self.assertNotIn("PRIVATE-", json.dumps(result))
        self.assertNotIn(SOURCE, json.dumps(result))
        self.assertEqual(self.report.read_bytes(), before_report)
        self.assertEqual(self.git("status", "--porcelain"), before_status)
        self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(receipt.read_bytes()), result)
        seal = result.pop("revision_hmac_sha256")
        self.assertEqual(seal, keyed_digest(KEY, REVISION_SCHEMA.encode(), canonical_json(result)))
        before = receipt.read_bytes()
        self.assertEqual(self.invoke(self.args() + ["--output", str(receipt)])[0], 2)
        self.assertEqual(receipt.read_bytes(), before)

    def test_nested_unicode_path_and_incomplete_report(self):
        self.prepare(complete=False)
        code, result, err = self.invoke(self.args())
        self.assertEqual(code, 3, err)
        self.assertEqual(result["revision_state"], "SELECTED_BYTES_MATCH")
        self.assertEqual(result["file_counts"]["matched"], 2)
        self.assertTrue(result["report_has_warnings"])

    def test_dirty_selected_bytes_and_untracked_selection_are_not_matched(self):
        (self.project / SOURCE).write_bytes(b"changed source\nline2\n")
        (self.project / THIRD).write_bytes(b"untracked source")
        self.prepare(paths=(SOURCE, OTHER, THIRD))
        code, result, err = self.invoke(self.args())
        self.assertEqual(code, 3, err)
        self.assertEqual(result["revision_state"], "SELECTED_BYTES_MISMATCH")
        self.assertEqual(result["file_counts"]["matched"], 1)
        self.assertEqual(result["file_counts"]["content_mismatch"], 1)
        self.assertEqual(result["file_counts"]["not_in_commit"], 1)

    def test_head_mismatch_and_mutated_current_snapshot(self):
        self.prepare()
        self.assertEqual(self.invoke(self.args("0" * 40))[1]["revision_state"], "HEAD_MISMATCH")
        (self.project / SOURCE).write_bytes(b"modified after assessment")
        code, result, err = self.invoke(self.args())
        self.assertEqual(code, 2, err)
        self.assertIsNone(result)

    def test_head_change_during_check_is_never_match(self):
        self.prepare(paths=(SOURCE,))
        with patch("magi_sec.adapters.assessment_revision._Git.head",
                   side_effect=[self.commit, "0" * 40]):
            code, result, err = self.invoke(self.args())
        self.assertEqual(code, 3, err)
        self.assertEqual(result["revision_state"], "HEAD_CHANGED_DURING_CHECK")

    def test_wrong_key_commit_report_or_snapshot_rejected_before_git(self):
        self.prepare()
        with patch("magi_sec.adapters.assessment_revision.bounded_process") as git:
            self.assertEqual(self.invoke(self.args(), key=b"x" * 32)[0], 2)
            self.assertEqual(self.invoke(self.args("HEAD"))[0], 2)
            old = self.report.read_bytes()
            report = json.loads(old)
            report["round_id"] = "different"
            self.report.write_text(json.dumps(report))
            self.assertEqual(self.invoke(self.args())[0], 2)
            self.report.write_bytes(old)
            self.snapshot.write_bytes(encode_snapshot(create_source_snapshot(self.project, (SOURCE,), self.scope, KEY)))
            self.assertEqual(self.invoke(self.args())[0], 2)
            git.assert_not_called()

    def test_unanchored_report_is_not_binding(self):
        self.prepare(anchored=False)
        with patch("magi_sec.adapters.assessment_revision.bounded_process") as git:
            self.assertEqual(self.invoke(self.args())[0], 2)
            git.assert_not_called()

    def test_git_failure_is_redacted_and_no_receipt(self):
        from magi_sec.adapters.process import ProcessResult
        self.prepare()
        path = self.root / "receipt.json"
        with patch("magi_sec.adapters.assessment_revision.bounded_process",
                   return_value=ProcessResult(None, b"PRIVATE-GIT-OUTPUT", "timeout")) as git:
            code, result, err = self.invoke(self.args() + ["--output", str(path)])
            self.assertEqual(code, 2)
            self.assertIsNone(result)
            self.assertFalse(path.exists())
            self.assertNotIn("PRIVATE-", err)
            env = git.call_args.kwargs["env"]
            self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "")
            self.assertEqual(env["GIT_NO_LAZY_FETCH"], "1")
            self.assertNotIn("MAGI_EVIDENCE_HMAC_KEY", env)

    def test_sha256_repository(self):
        shutil.rmtree(self.project / ".git")
        self.git("init", "-q", "--object-format=sha256")
        self.git("add", "--", SOURCE, OTHER)
        self.git("commit", "-qm", "synthetic SHA256 baseline")
        self.commit = self.git("rev-parse", "HEAD").decode().strip()
        self.assertEqual(len(self.commit), 64)
        self.prepare()
        code, result, err = self.invoke(self.args())
        self.assertEqual(code, 0, err)
        self.assertEqual(result["file_counts"]["matched"], 2)

    def test_non_regular_git_tree_entry_and_linked_git_metadata(self):
        # The same current bytes must not match a symlink object in Git.
        source = self.project / SOURCE
        source.unlink()
        source.symlink_to("example.py")
        self.git("add", "--", SOURCE)
        self.git("commit", "-qm", "synthetic link")
        self.commit = self.git("rev-parse", "HEAD").decode().strip()
        source.unlink()
        # Candidate range must include two real lines to be imported.
        source.write_bytes(b"example.py\nline2\n")
        self.prepare(paths=(SOURCE,))
        code, result, err = self.invoke(self.args())
        self.assertEqual(code, 3, err)
        self.assertEqual(result["file_counts"]["not_regular_blob"], 1)
        metadata = self.project / ".git"
        outside = self.root / "outside-git"
        metadata.rename(outside)
        metadata.symlink_to(outside, target_is_directory=True)
        with patch("magi_sec.adapters.assessment_revision.bounded_process") as git:
            self.assertEqual(self.invoke(self.args())[0], 2)
            git.assert_not_called()

    def test_git_replacement_objects_ignored(self):
        self.prepare(paths=(SOURCE,))
        original = self.git("rev-parse", "HEAD").decode().strip()
        (self.project / SOURCE).write_bytes(b"replacement content\n")
        self.git("add", "--", SOURCE)
        self.git("commit", "-qm", "other commit")
        replacement = self.git("rev-parse", "HEAD").decode().strip()
        self.git("reset", "--hard", original)
        self.git("replace", original, replacement)
        code, result, err = self.invoke(self.args())
        self.assertEqual(code, 0, err)
        self.assertEqual(result["revision_state"], "SELECTED_BYTES_MATCH")
