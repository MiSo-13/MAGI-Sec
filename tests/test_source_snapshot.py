"""Approved source inventory, drift checks and anchored proposal integration."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.artifact_scope import parse_artifact_scope
from magi_sec.adapters.assessment_compare import compare_assessments
from magi_sec.adapters.assessment_workspace import (
    AssessmentLimitError, collect_assessment, load_prepared_assessment, prepare_assessment,
)
from magi_sec.adapters.source_review_import import import_source_review
from magi_sec.adapters.source_snapshot import (
    MAX_FILES, MAX_FILE_BYTES, create_source_snapshot, encode_snapshot, verify_source_snapshot,
)
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.detector_report import render_detector_report, render_detector_request
from magi_sec.cli import main

KEY = bytes(range(32))
EXAMPLE = Path(__file__).resolve().parents[1] / "examples/source-review"
SOURCE = "src/example.py"
OTHER = "src/control.py"
OPTIONS = {"engine_version": "synthetic-agent", "rules_version": "checklist-1",
           "observed_at": "2026-01-01T00:00:00Z"}


@unittest.skipUnless(sys.platform in ("linux", "darwin"), "source snapshots require Linux or macOS")
class SourceSnapshotTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.project = self.root / "project"
        (self.project / "src").mkdir(parents=True)
        (self.project / SOURCE).write_bytes(b"# PRIVATE-SYNTHETIC-CONTEXT\r\nline2\nline3\n")
        (self.project / OTHER).write_bytes(b"first\rsecond")
        self.scope_path = self.root / "scope.json"
        self.scope_path.write_bytes((EXAMPLE / "scope.json").read_bytes())
        self.scope = parse_artifact_scope(self.scope_path.read_bytes(), "source")
        self.snapshot_path = self.root / "snapshot.json"

    def create(self, paths=(SOURCE,), *, scope=None, key=KEY, root=None):
        return create_source_snapshot(root or self.project, paths, scope or self.scope, key)

    def save(self, paths=(SOURCE,), name="snapshot.json"):
        snapshot = self.create(paths)
        path = self.root / name
        path.write_bytes(encode_snapshot(snapshot))
        return path, snapshot

    def verify(self, raw, *, root=None, scope=None, key=KEY):
        return verify_source_snapshot(raw, root or self.project, scope or self.scope, key)

    def invoke(self, args, *, key=KEY):
        out, err = StringIO(), StringIO()
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": key.hex()}), \
                redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def write_proposals(self, *rows, name="proposals.json"):
        path = self.root / name
        path.write_text(json.dumps({
            "schema_version": "magi-source-candidates/1", "state": "COMPLETED",
            "candidates": list(rows),
        }))
        return path

    def row(self, path=SOURCE, start=1, end=2):
        return {"path": path, "start_line": start, "end_line": end,
                "cwe_id": "CWE-862", "severity": "medium"}

    def prepare(self, round_id, snapshot, proposals, *, observed=OPTIONS["observed_at"]):
        output = self.root / round_id
        code, raw, err = self.invoke([
            "assessment-prepare", "--tool", "source-review", "--assessment-id", "backend-review",
            "--round-id", round_id, "--input", str(proposals), "--scope", str(self.scope_path),
            "--engine-version", OPTIONS["engine_version"], "--rules-version", OPTIONS["rules_version"],
            "--observed-at", observed, "--source-snapshot", str(snapshot), "--snapshot-root",
            str(self.project), "--output-dir", str(output),
        ])
        self.assertIn(code, (0, 3), err)
        return output, code, json.loads(raw)

    def test_deterministic_metadata_only_and_line_semantics(self):
        (self.project / "src/empty.py").write_bytes(b"")
        one = self.create((SOURCE, OTHER, "src/empty.py"))
        two = self.create(("src/empty.py", OTHER, "./" + SOURCE))
        self.assertEqual(one, two)
        files = {file.path: file for file in one.files}
        self.assertEqual(files[SOURCE].line_count, 3)
        self.assertEqual(files[OTHER].line_count, 2)
        self.assertEqual(files["src/empty.py"].line_count, 0)
        raw = encode_snapshot(one)
        self.assertNotIn(b"PRIVATE-SYNTHETIC-CONTEXT", raw)
        self.assertNotIn(KEY.hex().encode(), raw)
        self.assertNotIn(str(self.project).encode(), raw)
        self.assertNotIn(SOURCE, json.dumps(one.summary()))
        self.assertEqual(self.verify(raw), one)

    def test_selection_validated_before_any_source_read(self):
        for paths in (
            (), (SOURCE, "./" + SOURCE), ("src/../outside.py",), ("/tmp/foreign.py",),
            ("other/outside.py",), ("src/.env",), ("src/credentials.json",),
            ("src/secrets/value.py",), ("src/archive.zip",),
            tuple(f"src/file{i}.py" for i in range(MAX_FILES + 1)),
        ):
            with self.subTest(paths=str(paths)[:100]), patch(
                    "magi_sec.adapters.source_snapshot._root_directory",
                    side_effect=AssertionError("unauthorized source read")):
                with self.assertRaises(DetectorInputError):
                    self.create(paths)

    def test_reject_linked_root_parents_and_leaves(self):
        outside = self.root / "outside"
        outside.mkdir()
        target = outside / "source.py"
        target.write_text("SAFE-SYNTHETIC")
        (self.project / "src/link.py").symlink_to(target)
        (self.project / "src/linked-dir").symlink_to(outside, target_is_directory=True)
        symlink_root = self.root / "root-link"
        symlink_root.symlink_to(self.project, target_is_directory=True)
        os.link(target, self.project / "src/hard.py")
        for path in ("src/link.py", "src/linked-dir/source.py", "src/hard.py"):
            with self.subTest(path=path), self.assertRaises((OSError, DetectorInputError)):
                self.create((path,))
        with self.assertRaises((OSError, DetectorInputError)):
            self.create(root=symlink_root)

    def test_ordinary_authentication_source_names_are_allowed(self):
        (self.project / "src/token_service.py").write_text("class TokenService: pass")
        snapshot = self.create(("src/token_service.py",))
        self.assertEqual(len(snapshot.files), 1)

    def test_verify_rejects_symlink_replacement(self):
        raw = encode_snapshot(self.create())
        target = self.root / "external.py"
        path = self.project / SOURCE
        target.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(target)
        with self.assertRaises((OSError, DetectorInputError)):
            self.verify(raw)

    def test_special_file_binary_size_and_total_budget_rejected(self):
        os.mkfifo(self.project / "src/fifo.py")
        (self.project / "src/binary.py").write_bytes(b"\x00\x01")
        (self.project / "src/oversize.py").write_bytes(b"x" * (MAX_FILE_BYTES + 1))
        (self.project / "src/dir.py").mkdir()
        for path in ("src/fifo.py", "src/binary.py", "src/oversize.py", "src/dir.py"):
            with self.subTest(path=path), self.assertRaises((OSError, DetectorInputError)):
                self.create((path,))
        with patch("magi_sec.adapters.source_snapshot.MAX_TOTAL_BYTES", 10), self.assertRaises(DetectorInputError):
            self.create((SOURCE, OTHER))

    def test_tamper_wrong_key_scope_and_drift_fail(self):
        snapshot = self.create()
        raw = encode_snapshot(snapshot)
        other_scope = parse_artifact_scope(self.scope_path.read_bytes().replace(b"SYNTHETIC-REVIEW", b"OTHER-REVIEW"),
                                          "source")
        modified = json.loads(raw)
        modified["files"][0]["content_hmac_sha256"] = "a" * 64
        for bad, scope, key in ((json.dumps(modified).encode(), self.scope, KEY),
                                (raw, other_scope, KEY), (raw, self.scope, b"x" * 32)):
            with self.subTest(key=key[:1]), patch("magi_sec.adapters.source_snapshot._root_directory",
                                                side_effect=AssertionError("invalid snapshot read")):
                with self.assertRaises(DetectorInputError):
                    self.verify(bad, scope=scope, key=key)
        # Same-sized changes must still be detected by keyed content digest.
        path = self.project / SOURCE
        path.write_bytes(path.read_bytes().replace(b"line2", b"LINE2"))
        with self.assertRaisesRegex(DetectorInputError, "contents changed"):
            self.verify(raw)
        path.unlink()
        with self.assertRaises((OSError, DetectorInputError)):
            self.verify(raw)

    def test_create_verify_cli_private_no_overwrite(self):
        args = ["source-snapshot", "--project-root", str(self.project), "--scope", str(self.scope_path),
                "--file", SOURCE, "--output", str(self.snapshot_path)]
        code, output, _ = self.invoke(args)
        self.assertEqual(code, 0)
        self.assertNotIn(SOURCE, output)
        self.assertEqual(self.snapshot_path.stat().st_mode & 0o777, 0o600)
        old = self.snapshot_path.read_bytes()
        code, _, _ = self.invoke(args)
        self.assertEqual(code, 2)
        self.assertEqual(self.snapshot_path.read_bytes(), old)
        code, output, err = self.invoke(["source-snapshot-verify", "--project-root", str(self.project),
                                         "--scope", str(self.scope_path), "--snapshot", str(self.snapshot_path)])
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(output)["current_bytes_match"])
        self.assertNotIn(SOURCE, output)

    def test_anchored_proposals_exclude_missing_and_invalid_lines(self):
        snapshot = self.create()
        verified = self.verify(encode_snapshot(snapshot))
        raw = self.write_proposals(self.row(), self.row(OTHER), self.row(end=4)).read_bytes()
        report = import_source_review(raw, self.scope, KEY, snapshot=verified, **OPTIONS)
        unanchored = import_source_review(raw, self.scope, KEY, **OPTIONS)
        self.assertTrue(report.has_warnings)
        self.assertEqual(report.counts["source_not_in_snapshot"], 1)
        self.assertEqual(report.counts["source_line_out_of_range"], 1)
        self.assertEqual(len(report.candidates), 1)
        candidate = report.candidates[0]
        self.assertIn(candidate.candidate_id, [c.candidate_id for c in unanchored.candidates])
        self.assertEqual(candidate.evidence_validation, "UNVALIDATED")
        request = render_detector_request(report, candidate.candidate_id, "round-1")
        self.assertIn("file and lines matched captured inventory", request)
        self.assertIn("claim unvalidated", request)
        self.assertNotIn(SOURCE, render_detector_report(report) + request)
        self.assertNotIn("PRIVATE-SYNTHETIC-CONTEXT", render_detector_report(report) + request)
        self.assertEqual(report.coverage, "NOT_ATTESTED")

    def test_direct_assessment_and_scan_import_reverify_current_source(self):
        saved, snapshot = self.save()
        proposals = self.write_proposals(self.row())
        bundle, code, manifest = self.prepare("round-1", saved, proposals)
        self.assertEqual(code, 0)
        self.assertEqual(len(manifest["requests"]), 1)
        report = collect_assessment(bundle, KEY)
        context = report["source_contexts"]["source-review"]
        self.assertEqual(context["source_snapshot_hmac_sha256"], snapshot.snapshot_hmac_sha256)
        self.assertEqual(report["findings"][0]["status"], "INCONCLUSIVE")
        args = ["scan-import", "--tool", "source-review", "--input", str(proposals),
                "--scope", str(self.scope_path), "--engine-version", OPTIONS["engine_version"],
                "--rules-version", OPTIONS["rules_version"], "--observed-at", OPTIONS["observed_at"],
                "--source-snapshot", str(saved), "--snapshot-root", str(self.project)]
        code, output, err = self.invoke(args)
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(output)["source_snapshot_hmac_sha256"], snapshot.snapshot_hmac_sha256)
        (self.project / SOURCE).write_text("stale")
        code, output, _ = self.invoke(args)
        self.assertEqual(code, 2)
        self.assertEqual(output, "")
        _, code, manifest = self.prepare("round-2", saved, proposals)
        self.assertEqual(code, 3)
        self.assertEqual(manifest["requests"], [])
        self.assertEqual(manifest["sources"][0]["state"], "FAILED")

    def test_cli_snapshot_pair_and_wrong_tool_rejected(self):
        saved, _ = self.save()
        proposals = self.write_proposals(self.row())
        base = ["scan-import", "--tool", "source-review", "--input", str(proposals),
                "--scope", str(self.scope_path), "--engine-version", OPTIONS["engine_version"],
                "--rules-version", OPTIONS["rules_version"], "--observed-at", OPTIONS["observed_at"]]
        for args in (base + ["--source-snapshot", str(saved)],
                     base + ["--snapshot-root", str(self.project)],
                     [arg if arg != "source-review" else "semgrep" for arg in base]
                     + ["--snapshot-root", str(self.project), "--source-snapshot", str(saved)]):
            code, output, _ = self.invoke(args)
            self.assertEqual(code, 2)
            self.assertEqual(output, "")

    def test_plan_options_and_aggregate_read_budget(self):
        saved, _ = self.save()
        proposals = self.write_proposals(self.row())
        source = {
            "source_id": "ai", "tool": "source-review", "input": proposals.name,
            "scope": self.scope_path.name, "source_snapshot": saved.name,
            "snapshot_root": self.project.name, **OPTIONS,
        }
        plan = {"schema_version": "magi-assessment-plan/1", "assessment_id": "backend-review",
                "round_id": "r1", "sources": [source]}
        plan_path = self.root / "plan.json"
        plan_path.write_text(json.dumps(plan))
        destination = self.root / "plan-run"
        max_input = sum(p.stat().st_size for p in (saved, proposals, self.scope_path))
        with patch("magi_sec.adapters.assessment_workspace.MAX_TOTAL_INPUT", max_input):
            with self.assertRaises(AssessmentLimitError):
                prepare_assessment(plan_path, destination, KEY)
        self.assertFalse(destination.exists())
        prepare_assessment(plan_path, destination, KEY)
        self.assertEqual(len(load_prepared_assessment(destination, KEY).requests), 1)
        for invalid in ({k: v for k, v in source.items() if k != "snapshot_root"},
                        dict(source, tool="semgrep"), dict(source, snapshot_root="../outside")):
            plan_path.write_text(json.dumps(dict(plan, sources=[invalid])))
            with self.assertRaises(DetectorInputError):
                prepare_assessment(plan_path, self.root / "invalid", KEY)

    def test_retest_with_changed_bytes_and_changed_selection(self):
        saved, _ = self.save()
        first, _, _ = self.prepare("first", saved, self.write_proposals(self.row()))
        (self.project / SOURCE).write_bytes(b"# PRIVATE-SYNTHETIC-CONTEXT\r\nLINE2\nline3\n")
        newer, _ = self.save(name="newer.json")
        second, _, _ = self.prepare("second", newer, self.write_proposals(self.row()),
                                    observed="2026-01-02T00:00:00Z")
        different, _ = self.save((OTHER,), name="different.json")
        third, _, _ = self.prepare("third", different, self.write_proposals(),
                                   observed="2026-01-03T00:00:00Z")
        paths = []
        for bundle in (first, second, third):
            path = self.root / (bundle.name + ".json")
            path.write_text(json.dumps(collect_assessment(bundle, KEY)))
            paths.append(path)
        comparable = compare_assessments(paths[0], paths[1], KEY)
        self.assertEqual(comparable["sources"][0]["comparison_state"], "MATCHING_DECLARATIONS")
        self.assertIn("source_snapshot_hmac_sha256", comparable["sources"][0]["changed_context_fields"])
        self.assertEqual(comparable["findings"][0]["change"], "PERSISTING_CANDIDATE")
        changed = compare_assessments(paths[1], paths[2], KEY)
        self.assertEqual(changed["sources"][0]["comparison_state"], "SOURCE_SELECTION_CHANGED")
        self.assertEqual(changed["findings"][0]["change"], "COMPARISON_UNAVAILABLE")
