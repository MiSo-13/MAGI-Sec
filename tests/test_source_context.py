"""Private graph input, minimized context and opt-in discovery contracts."""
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
from magi_sec.adapters.local_cli import StructuredResult, client_arguments
from magi_sec.adapters.source_context import (
    build_source_context, encode_context, load_source_context, parse_range_args,
    parse_selection, stage_graph_sources,
)
from magi_sec.adapters.source_discovery import (
    DISCOVERY_SCHEMA_JSON, discovery_prompt, normalize_discovery_response,
)
from magi_sec.adapters.source_review_import import import_source_review
from magi_sec.adapters.source_snapshot import create_source_snapshot, encode_snapshot
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.execution import Client
from magi_sec.cli import main
from magi_sec.domain.models import AssessmentState

KEY = bytes(range(32))
SOURCE = "src/example.py"
OTHER = "src/control.py"
SCOPE = Path(__file__).resolve().parents[1] / "examples/source-review/scope.json"


@unittest.skipUnless(sys.platform.startswith("linux"), "source snapshots require Linux")
class SourceContextTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.project = self.root / "project"
        (self.project / "src").mkdir(parents=True)
        (self.project / SOURCE).write_bytes(b"# PRIVATE-UNSELECTED\r\nline2\nline3\n")
        (self.project / OTHER).write_bytes(b"# PRIVATE-OTHER\n")
        (self.project / "src/unlisted.py").write_bytes(b"# PRIVATE-UNLISTED\n")
        self.scope = parse_artifact_scope(SCOPE.read_bytes(), "source")
        self.snapshot = create_source_snapshot(self.project, (SOURCE, OTHER), self.scope, KEY)
        self.raw = encode_snapshot(self.snapshot)
        self.snapshot_path = self.root / "snapshot.json"
        self.snapshot_path.write_bytes(self.raw)

    def context(self, *ranges, **kwargs):
        return build_source_context(self.raw, self.project, self.scope, KEY,
                                    parse_range_args(list(ranges or (SOURCE + ":2-3",))), **kwargs)

    def invoke(self, args):
        out, err = StringIO(), StringIO()
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}), \
                redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def row(self, path=SOURCE, start=2, end=3):
        return {"path": path, "start_line": start, "end_line": end,
                "cwe_id": "CWE-862", "severity": "medium"}

    def response(self, *rows, state="COMPLETED"):
        return json.dumps({"schema_version": "magi-source-candidates/1",
                           "state": state, "candidates": list(rows)}).encode()

    def cli_context(self):
        path = self.root / "context.json"
        code, output, error = self.invoke([
            "source-context", "--scope", str(SCOPE), "--project-root", str(self.project),
            "--snapshot", str(self.snapshot_path), "--range", SOURCE + ":2-3", "--output", str(path),
        ])
        self.assertEqual(code, 0, error)
        self.assertNotIn("line2", output)
        return path, json.loads(output)

    def test_minimized_context_merges_overlaps_and_preserves_bytes(self):
        context = self.context(SOURCE + ":2-2", SOURCE + ":2-3")
        self.assertEqual(len(context.slices), 1)
        self.assertEqual(context.slices[0].source, "line2\nline3\n")
        self.assertLess(context.selected_bytes, context.snapshot_bytes)
        self.assertFalse(context.complete_selection)
        self.assertEqual(load_source_context(encode_context(context), KEY), context)
        for private in (b"PRIVATE-UNSELECTED", b"PRIVATE-OTHER", b"PRIVATE-UNLISTED", KEY.hex().encode()):
            self.assertNotIn(private, discovery_prompt(context))

    def test_full_selection(self):
        context = self.context(SOURCE + ":1-3", OTHER + ":1-1")
        self.assertTrue(context.complete_selection)
        self.assertEqual(context.selected_bytes, context.snapshot_bytes)
        self.assertEqual(normalize_discovery_response(self.response(), context)["state"], "COMPLETED")

    def test_invalid_ranges_budgets_and_snapshot_drift(self):
        for coordinate in ("src/unlisted.py:1-1", SOURCE + ":2-4", "../secret.py:1-1",
                           SOURCE + ":3-2", SOURCE + ":0-1"):
            with self.subTest(coordinate=coordinate), self.assertRaises(DetectorInputError):
                self.context(coordinate)
        with self.assertRaises(DetectorInputError):
            self.context(max_bytes=1)
        (self.project / OTHER).write_text("changed")
        with self.assertRaises(DetectorInputError):
            self.context()

    def test_selection_and_seal_validation(self):
        data = {"schema_version": "magi-source-selection/1",
                "ranges": [{"path": SOURCE, "start_line": 2, "end_line": 3}]}
        self.assertEqual(parse_selection(json.dumps(data).encode()), parse_range_args([SOURCE + ":2-3"]))
        data["ranges"][0]["source"] = "untrusted"
        with self.assertRaises(DetectorInputError):
            parse_selection(json.dumps(data).encode())
        raw = encode_context(self.context())
        with self.assertRaises(DetectorInputError):
            load_source_context(raw.replace(b"line2", b"lineX"), KEY)
        with self.assertRaises(DetectorInputError):
            load_source_context(raw, b"x" * 32)

    def test_graph_staging_only_exact_approved_files(self):
        dest = self.root / "index"
        summary = stage_graph_sources(self.raw, self.project, self.scope, KEY, dest)
        self.assertFalse(summary["index_built"])
        self.assertEqual({str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file()}, {SOURCE, OTHER})
        self.assertEqual((dest / SOURCE).read_bytes(), (self.project / SOURCE).read_bytes())
        self.assertEqual(dest.stat().st_mode & 0o777, 0o700)
        self.assertEqual((dest / SOURCE).stat().st_mode & 0o777, 0o600)
        with self.assertRaises(DetectorInputError):
            stage_graph_sources(self.raw, self.project, self.scope, KEY, dest)

    def test_cli_graph_stage_then_context_via_selection(self):
        dest = self.root / "graph"
        base = ["--scope", str(SCOPE), "--project-root", str(self.project), "--snapshot", str(self.snapshot_path)]
        self.assertEqual(self.invoke(["source-graph-stage", *base, "--output-dir", str(dest)])[0], 0)
        selection = self.root / "selection.json"
        selection.write_text(json.dumps({"schema_version": "magi-source-selection/1",
                         "ranges": [{"path": SOURCE, "start_line": 2, "end_line": 3}]}))
        output = self.root / "packet.json"
        args = ["source-context", *base, "--selection", str(selection), "--output", str(output)]
        self.assertEqual(self.invoke(args)[0], 0)
        original = output.read_bytes()
        self.assertEqual(self.invoke(args)[0], 2)
        self.assertEqual(output.read_bytes(), original)

    def test_dry_run_no_client_and_wrong_approval(self):
        path, summary = self.cli_context()
        args = ["source-discover-run", "--context", str(path), "--client", "codex"]
        with patch("magi_sec.commands.source.LocalCLIAdapter") as adapter:
            code, output, error = self.invoke([*args, "--dry-run"])
            self.assertEqual(code, 0, error)
            self.assertEqual(json.loads(output)["planned_sessions"], 1)
            self.assertNotIn("line2", output)
            self.assertEqual(self.invoke([*args, "--allow-provider-transfer",
                             "--approved-context", "incorrect", "--output", str(self.root / "x")])[0], 2)
            output_path = self.root / "existing"
            output_path.write_bytes(b"existing")
            self.assertEqual(self.invoke([*args, "--allow-provider-transfer", "--approved-context",
                        summary["context_hmac_sha256"], "--output", str(output_path)])[0], 2)
            adapter.assert_not_called()

    def test_discovery_effort_timeout_and_consent_unchanged(self):
        path, summary = self.cli_context()
        args = ["source-discover-run", "--context", str(path), "--client", "codex"]
        with patch("magi_sec.commands.source.LocalCLIAdapter") as adapter:
            for mode, timeout in (("light", 60), ("deep", 180)):
                code, out, err = self.invoke([*args, "--mode", mode, "--dry-run"])
                self.assertEqual(code, 0, err)
                self.assertEqual(json.loads(out)["timeout_seconds"], timeout)
                self.assertEqual(json.loads(out)["review_profile"], mode)
                self.assertEqual(json.loads(out)["context_hmac_sha256"], summary["context_hmac_sha256"])
            code, out, err = self.invoke([*args, "--mode", "light", "--timeout", "10", "--dry-run"])
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["timeout_seconds"], 10)
            self.assertEqual(self.invoke([*args, "--mode", "deep", "--allow-provider-transfer",
                          "--approved-context", "bad", "--output", str(self.root / "new")])[0], 2)
            adapter.assert_not_called()

    def test_custom_profile_reused_for_discovery_and_context_without_consent_bypass(self):
        path, summary = self.cli_context()
        profile = self.root / "profile.json"
        profile.write_text(json.dumps({
            "schema_version": "magi-review-profile/1", "profile_id": "my-source",
            "base_mode": "light", "client": "claude",
            "models": {"claude": "test-claude"},
            "budgets": {"source_bytes": 16, "session_timeout": 23},
        }))
        context_path = self.root / "custom-context.json"
        code, out, err = self.invoke(["source-context", "--scope", str(SCOPE),
            "--project-root", str(self.project), "--snapshot", str(self.snapshot_path),
            "--range", SOURCE + ":2-3", "--output", str(context_path), "--profile", str(profile)])
        self.assertEqual(code, 0, err)
        ctx = json.loads(out)
        self.assertEqual(ctx["max_source_bytes"], 16)
        args = ["source-discover-run", "--context", str(path), "--profile", str(profile)]
        with patch("magi_sec.commands.source.LocalCLIAdapter") as adapter:
            code, out, err = self.invoke([*args, "--dry-run"])
            self.assertEqual(code, 0, err)
            plan = json.loads(out)
            self.assertEqual(plan["custom_profile"], ctx["custom_profile"])
            self.assertEqual((plan["client"], plan["model"], plan["timeout_seconds"]),
                             ("claude", "test-claude", 23))
            code, out, err = self.invoke([*args, "--client", "codex", "--model", "override",
                                          "--timeout", "11", "--dry-run"])
            self.assertEqual(code, 0, err)
            plan = json.loads(out)
            self.assertEqual((plan["client"], plan["model"], plan["timeout_seconds"]),
                             ("codex", "override", 11))
            self.assertEqual(self.invoke([*args, "--allow-provider-transfer", "--approved-context", "bad",
                                         "--output", str(self.root / "new")])[0], 2)
            self.assertEqual(self.invoke([*args, "--allow-provider-transfer", "--approved-context",
                                         summary["context_hmac_sha256"], "--approved-profile", "wrong",
                                         "--output", str(self.root / "new")])[0], 2)
            adapter.assert_not_called()

    def test_both_clients_use_minimized_prompt_and_importable_proposals(self):
        path, summary = self.cli_context()
        for client in Client:
            with self.subTest(client=client), patch("magi_sec.commands.source.LocalCLIAdapter") as adapter:
                adapter.return_value.run_structured.return_value = StructuredResult(
                    AssessmentState.COMPLETED, "synthetic", self.response(self.row()))
                output = self.root / (client.value + ".json")
                code, log, error = self.invoke([
                    "source-discover-run", "--context", str(path), "--client", client.value,
                    "--allow-provider-transfer", "--approved-context", summary["context_hmac_sha256"],
                    "--output", str(output),
                ])
                self.assertEqual(code, 3, error)  # Valid partial proposal, not full coverage.
                self.assertEqual(json.loads(log)["discovery_state"], "PARTIAL")
                prompt, config = adapter.return_value.run_structured.call_args.args
                self.assertEqual(config.client, client)
                self.assertNotIn(b"PRIVATE-UNSELECTED", prompt)
                self.assertIn(b"line2", prompt)
                self.assertEqual(adapter.return_value.run_structured.call_args.kwargs["schema_json"],
                                 DISCOVERY_SCHEMA_JSON)
                report = import_source_review(output.read_bytes(), self.scope, KEY,
                     engine_version="synthetic", rules_version="test", observed_at="2026-01-01T00:00:00Z",
                     snapshot=self.snapshot)
                self.assertEqual(len(report.candidates), 1)

    def test_outside_selection_invalid_no_file_or_raw_output(self):
        path, summary = self.cli_context()
        for row in (self.row(OTHER, 1, 1), self.row(SOURCE, 1, 2),
                    {**self.row(), "extra": "PRIVATE-MODEL-OUTPUT"}):
            with self.subTest(row=row), patch("magi_sec.commands.source.LocalCLIAdapter") as adapter:
                adapter.return_value.run_structured.return_value = StructuredResult(
                    AssessmentState.COMPLETED, response=self.response(row))
                output = self.root / "bad.json"
                code, log, error = self.invoke([
                    "source-discover-run", "--context", str(path), "--client", "claude",
                    "--allow-provider-transfer", "--approved-context", summary["context_hmac_sha256"],
                    "--output", str(output),
                ])
                self.assertEqual(code, 3)
                self.assertFalse(output.exists())
                self.assertNotIn("PRIVATE-MODEL-OUTPUT", log + error)
                self.assertEqual(json.loads(log)["execution_state"], "INVALID")

    def test_discovery_schema_routed_to_clients(self):
        claude = client_arguments(Client.CLAUDE, None, schema_json=DISCOVERY_SCHEMA_JSON)
        self.assertEqual(claude[claude.index("--json-schema") + 1], DISCOVERY_SCHEMA_JSON)
        codex = client_arguments(Client.CODEX, None, schema_json=DISCOVERY_SCHEMA_JSON)
        self.assertIn("--output-schema", codex)
