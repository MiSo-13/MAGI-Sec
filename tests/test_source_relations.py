"""Portable graph hints expand only verified diff context within approved budgets."""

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
from magi_sec.adapters.assessment_workspace import load_prepared_assessment
from magi_sec.adapters.git_diff_context import build_git_diff_context
from magi_sec.adapters.source_context import LineRange, build_source_context, encode_context, load_source_context
from magi_sec.adapters.source_discovery import discovery_prompt, normalize_discovery_response
from magi_sec.adapters.source_review_context import bind_candidate_source
from magi_sec.adapters.source_snapshot import create_source_snapshot, encode_snapshot, _read_file
from magi_sec.adapters.source_relations import RELATION_SCHEMA
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.cli import main
from magi_sec.domain.models import ParticipantRole

KEY = bytes(range(32))
EXAMPLE = Path(__file__).resolve().parents[1] / "examples/source-review"
A, B, C, D, E, F = (f"src/{name}.py" for name in ("api", "caller", "callee", "dependency", "isolated", "other"))
PATHS = (A, B, C, D, E, F)


def node(path, start, end):
    return {"path": path, "start_line": start, "end_line": end}


def edge(source, target, kind="CALL"):
    return {"source": source, "target": target, "kind": kind}


@unittest.skipUnless(sys.platform.startswith("linux"), "source snapshots require Linux")
class SourceRelationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.project = self.root / "project"
        (self.project / "src").mkdir(parents=True)
        for path in PATHS:
            name = Path(path).stem.upper()
            (self.project / path).write_bytes("".join(f"{name}_LINE_{n:03d}\n" for n in range(1, 101)).encode())
        (self.project / "src/unapproved.py").write_bytes(b"PRIVATE-UNAPPROVED\n")
        self.scope_file = self.root / "scope.json"
        self.scope_file.write_bytes((EXAMPLE / "scope.json").read_bytes())
        self.scope = parse_artifact_scope(self.scope_file.read_bytes(), "source")
        self.snapshot_file = self.root / "snapshot.json"
        self.snapshot = self.capture()
        self.diff = (f"diff --git a/{A} b/{A}\n--- a/{A}\n+++ b/{A}\n"
                     "@@ -50 +50 @@\n-PRIVATE-REMOVED\n+API_LINE_050\n").encode()
        self.diff_file = self.root / "change.diff"
        self.diff_file.write_bytes(self.diff)
        self.origin = node(A, 49, 51)
        self.caller = node(B, 8, 10)
        self.callee = node(C, 18, 20)
        self.dep = node(D, 28, 30)
        self.edges = [
            edge(self.caller, self.origin),  # incoming caller
            edge(self.origin, self.callee),  # outgoing callee
            edge(self.callee, self.dep, "REFERENCE"),
            edge(node(E, 1, 3), node(F, 1, 3), "IMPORT"),
        ]
        self.hints_file = self.root / "relations.json"
        self.output = self.root / "context.json"

    def capture(self):
        inventory = create_source_snapshot(self.project, PATHS, self.scope, KEY)
        self.snapshot_file.write_bytes(encode_snapshot(inventory))
        return inventory

    def document(self, edges=None, **fields):
        return {"schema_version": RELATION_SCHEMA,
                "snapshot_hmac_sha256": self.snapshot.snapshot_hmac_sha256,
                "origin": "codegraph", "edges": self.edges if edges is None else edges} | fields

    def raw(self, edges=None, **fields):
        return json.dumps(self.document(edges, **fields)).encode()

    def build(self, edges=None, **kwargs):
        return build_git_diff_context(self.diff, self.snapshot_file.read_bytes(), self.project, self.scope, KEY,
                                      raw_relations=self.raw(edges), surrounding_lines=0, **kwargs)

    def invoke(self, args):
        out, err = StringIO(), StringIO()
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}), redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, json.loads(out.getvalue()) if out.getvalue() else None, err.getvalue()

    def args(self, *extra, graph=True):
        self.hints_file.write_bytes(self.raw())
        return ["source-context", "--project-root", str(self.project), "--scope", str(self.scope_file),
                "--snapshot", str(self.snapshot_file), "--git-diff", str(self.diff_file),
                "--output", str(self.output), *(["--relations", str(self.hints_file)] if graph else []), *extra]

    def test_one_hop_bidirectional_and_deep_transitive_selection(self):
        light, summary = self.build(relation_depth=1)
        self.assertEqual({item.path for item in light.slices}, {A, B, C})
        self.assertEqual(summary["selection_mode"], "GIT_DIFF_RELATIONS")
        self.assertEqual(summary["relation_counts"]["seed_nodes"], 1)
        self.assertEqual(summary["relation_counts"]["related_ranges_added"], 2)
        self.assertEqual(summary["relation_counts"]["depth_boundary_nodes"], 1)
        self.assertEqual(summary["relation_counts"]["unreached_nodes"], 3)
        self.assertTrue(summary["has_warnings"])
        self.assertFalse(light.complete_selection)
        deep, deep_summary = self.build(relation_depth=2)
        self.assertEqual({item.path for item in deep.slices}, {A, B, C, D})
        self.assertEqual(deep_summary["relation_counts"]["unreached_nodes"], 2)
        self.assertEqual(deep_summary["relation_counts"]["depth_boundary_nodes"], 0)
        self.assertFalse(deep_summary["has_warnings"])
        self.assertEqual(deep_summary["relation_kinds"], {"CALL": 2, "IMPORT": 1, "REFERENCE": 1})
        self.assertFalse(deep_summary["relation_provenance_verified"])

    def test_stable_order_cycles_and_no_unapproved_source_reads(self):
        edges = self.edges + [edge(self.dep, self.origin, "REFERENCE"), edge(self.callee, self.origin)]
        with patch("magi_sec.adapters.source_snapshot._read_file", wraps=_read_file) as reads, \
                patch("subprocess.Popen", side_effect=AssertionError("external tool invocation")):
            first, summary = self.build(edges, relation_depth=3)
            self.assertEqual(reads.call_count, len(PATHS))
            self.assertEqual({call.args[1] for call in reads.call_args_list}, set(PATHS))
        second, _ = self.build(list(reversed(edges)), relation_depth=3)
        self.assertEqual(first, second)
        self.assertEqual(summary["relation_counts"]["related_ranges_added"], 3)
        self.assertEqual(summary["relation_counts"]["edges"], len(edges))
        self.assertNotIn("src/", json.dumps(summary))
        self.assertNotIn("PRIVATE", json.dumps(summary))
        self.assertEqual(load_source_context(encode_context(first), KEY), first)

    def test_context_budget_keeps_diff_and_never_traverses_rejected_endpoint(self):
        huge = node(B, 1, 100)
        edges = [edge(self.origin, huge), edge(huge, self.dep),
                 edge(self.origin, self.callee)]
        context, summary = self.build(edges, relation_depth=3, max_bytes=75)
        self.assertEqual({item.path for item in context.slices}, {A, C})
        self.assertTrue(summary["relation_warnings"])
        self.assertEqual(summary["relation_counts"]["skipped_context_budget_nodes"], 1)
        self.assertEqual(summary["relation_counts"]["unreached_nodes"], 1)
        self.assertEqual(summary["base_selected_bytes"], len(b"API_LINE_050\n"))
        self.assertEqual(context.selected_bytes, summary["base_selected_bytes"] + summary["related_selected_bytes"])
        self.assertLessEqual(context.selected_bytes, 75)
        with self.assertRaises(DetectorInputError):
            self.build(edges, max_bytes=1)  # do not truncate base diff

    def test_total_line_and_serialized_document_budgets_keep_base(self):
        (self.project / B).write_bytes(b"x\n" * 1000)
        self.snapshot = self.capture()
        context, summary = self.build([edge(self.origin, node(B, 1, 1000))], max_bytes=32768)
        self.assertEqual({item.path for item in context.slices}, {A})
        self.assertEqual(summary["relation_counts"]["skipped_context_budget_nodes"], 1)
        (self.project / B).write_bytes(("😀" * 6000 + "\n").encode("utf-8"))
        self.snapshot = self.capture()
        context, summary = self.build([edge(self.origin, node(B, 1, 1))], max_bytes=32768)
        self.assertEqual({item.path for item in context.slices}, {A})
        self.assertEqual(summary["relation_counts"]["skipped_context_budget_nodes"], 1)

    def test_range_cap_selects_stable_first_neighbor_and_reports_omissions(self):
        context, summary = self.build(relation_depth=3, max_related_ranges=1)
        # Lexical path/coordinate tie-break, not graph file order or native severity.
        self.assertEqual({item.path for item in context.slices}, {A, C})
        self.assertEqual(summary["relation_counts"]["related_ranges_added"], 1)
        self.assertEqual(summary["relation_counts"]["skipped_range_limit_nodes"], 2)
        self.assertTrue(summary["has_warnings"])

    def test_already_covered_and_overlapping_ranges_merge(self):
        larger, smaller = node(C, 8, 15), node(C, 10, 12)
        edges = [edge(self.origin, larger), edge(self.origin, smaller), edge(smaller, self.dep)]
        context, summary = self.build(edges, relation_depth=2, max_related_ranges=2)
        self.assertEqual([(s.start_line, s.end_line) for s in context.slices if s.path == C], [(8, 15)])
        self.assertEqual(summary["relation_counts"]["already_covered_nodes"], 1)
        self.assertEqual(summary["relation_counts"]["related_ranges_added"], 2)
        self.assertFalse(summary["has_warnings"])

    def test_disconnected_or_empty_graph_never_adds_source(self):
        diff_only, _ = build_git_diff_context(self.diff, self.snapshot_file.read_bytes(), self.project,
                                             self.scope, KEY, surrounding_lines=0)
        for edges in ([], [self.edges[-1]]):
            context, summary = self.build(edges)
            self.assertEqual(context, diff_only)
            self.assertEqual(summary["relation_counts"]["seed_nodes"], 0)
            self.assertTrue(summary["relation_warnings"])
        context, summary = build_git_diff_context(b"", self.snapshot_file.read_bytes(), self.project,
                                                  self.scope, KEY, raw_relations=self.raw())
        self.assertIsNone(context)
        self.assertFalse(summary["context_written"])

    def test_stale_or_invalid_hint_edges_fail_before_source_reads(self):
        variants = [
            self.raw(snapshot_hmac_sha256="0" * 64),
            self.raw(origin="https://example.invalid"),
            self.raw(extra="SECRET"),
            self.raw([edge(self.origin, node("src/unapproved.py", 1, 1))]),
            self.raw([edge(node(E, 1, 3), node("outside.py", 1, 1))]),  # disconnected, still rejected
            self.raw([edge(self.origin, node(B, 1, 101))]),
            self.raw([edge(self.origin, node(B, True, 1))]),
            self.raw([edge(self.origin, node("./" + B, 1, 1))]),
            self.raw([edge(self.origin, node(B, 1, 1), "EXECUTE")]),
            self.raw([edge(self.origin | {"source": "SECRET"}, self.callee)]),
            self.raw([self.edges[0], self.edges[0]]),
            self.raw([edge(self.origin, self.origin)]),
            self.raw([self.edges[0]] * 257),
            b'{"schema_version":"magi-source-relations/1","schema_version":"duplicate"}',
            b"x" * (64 * 1024 + 1),
        ]
        with patch("magi_sec.adapters.source_snapshot._root_directory", side_effect=AssertionError("source read")):
            for raw in variants:
                with self.subTest(raw=raw[:60]), self.assertRaises(DetectorInputError):
                    build_git_diff_context(self.diff, self.snapshot_file.read_bytes(), self.project,
                                           self.scope, KEY, raw_relations=raw)

    def test_graph_and_unrelated_snapshot_file_drift_fail_closed(self):
        for path in (B, E):
            original = (self.project / path).read_bytes()
            (self.project / path).write_bytes(original + b"modified\n")
            with self.assertRaises(DetectorInputError):
                self.build()
            (self.project / path).write_bytes(original)

    def test_cli_light_deep_custom_and_explicit_overrides(self):
        for mode, depth, limit, code_expected in (("light", 1, 8, 3), ("deep", 2, 24, 0)):
            self.output = self.root / (mode + ".json")
            code, summary, err = self.invoke(self.args("--mode", mode, "--surrounding-lines", "0"))
            self.assertEqual(code, code_expected, err)
            self.assertEqual(summary["relation_depth"], depth)
            self.assertEqual(summary["max_related_ranges"], limit)
            self.assertEqual(summary["review_profile"], mode)
            self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        profile = self.root / "profile.json"
        profile.write_text(json.dumps({"schema_version": "magi-review-profile/1",
                                       "profile_id": "custom", "base_mode": "deep",
                                       "budgets": {"source_bytes": 512, "diff_lines": 0}}))
        self.output = self.root / "custom.json"
        code, summary, err = self.invoke(self.args("--profile", str(profile), "--relation-depth", "1",
                                                  "--max-related-ranges", "1"))
        self.assertEqual(code, 3, err)
        self.assertEqual(summary["max_source_bytes"], 512)
        self.assertEqual(summary["max_related_ranges"], 1)
        self.assertEqual(summary["relation_depth"], 1)
        self.assertEqual(summary["custom_profile"]["profile_id"], "custom")

    def test_invalid_cli_combinations_budget_and_no_overwrite(self):
        for args in (self.args("--relation-depth", "1", graph=False),
                     self.args("--max-related-ranges", "1", graph=False),
                     self.args("--relation-depth", "0"), self.args("--relation-depth", "4"),
                     self.args("--max-related-ranges", "33"), self.args("--max-bytes", "1")):
            self.assertEqual(self.invoke(args)[0], 2)
            self.assertFalse(self.output.exists())
        options = self.args()
        offset = options.index("--git-diff")
        options[offset:offset + 2] = ["--range", f"{A}:50-50"]
        self.assertEqual(self.invoke(options)[0], 2)
        self.assertFalse(self.output.exists())
        self.assertEqual(self.invoke(self.args("--mode", "deep"))[0], 0)
        before = self.output.read_bytes()
        self.assertEqual(self.invoke(self.args("--mode", "deep"))[0], 2)
        self.assertEqual(self.output.read_bytes(), before)

    def test_selected_packet_smaller_than_full_and_compatible_with_discovery(self):
        graph, summary = self.build(relation_depth=2)
        full = build_source_context(self.snapshot_file.read_bytes(), self.project, self.scope, KEY,
                                    tuple(LineRange(path, 1, 100) for path in PATHS))
        self.assertLess(graph.selected_bytes, full.selected_bytes)
        self.assertLess(len(discovery_prompt(graph)), len(discovery_prompt(full)))
        prompt = discovery_prompt(graph)
        for forbidden in (b"PRIVATE-REMOVED", b"PRIVATE-UNAPPROVED", b"ISOLATED_LINE", b"OTHER_LINE",
                          b"relation_input_hmac_sha256", b"codegraph", KEY.hex().encode()):
            self.assertNotIn(forbidden, prompt)
        normalized = normalize_discovery_response(json.dumps({"schema_version": "magi-source-candidates/1",
                                        "state": "COMPLETED", "candidates": []}).encode(), graph)
        self.assertEqual(normalized["state"], "PARTIAL")
        self.output.write_bytes(encode_context(graph))
        with patch("magi_sec.commands.source.LocalCLIAdapter") as client:
            for provider in ("codex", "claude"):
                code, result, err = self.invoke(["source-discover-run", "--context", str(self.output),
                                                 "--client", provider, "--dry-run"])
                self.assertEqual(code, 0, err)
                self.assertEqual(result["context_hmac_sha256"], summary["context_hmac_sha256"])
            client.assert_not_called()

    def test_existing_three_role_candidate_binding_uses_same_related_context(self):
        graph, _ = self.build(relation_depth=2)
        proposals = self.root / "candidates.json"
        proposals.write_text(json.dumps({"schema_version": "magi-source-candidates/1",
                                         "state": "PARTIAL", "candidates": [
                    {"path": A, "start_line": 50, "end_line": 50, "cwe_id": "CWE-862", "severity": "medium"}]}))
        bundle = self.root / "round"
        code, manifest, err = self.invoke([
            "assessment-prepare", "--tool", "source-review", "--assessment-id", "synthetic",
            "--round-id", "round-1", "--input", str(proposals), "--scope", str(self.scope_file),
            "--source-snapshot", str(self.snapshot_file), "--snapshot-root", str(self.project),
            "--engine-version", "synthetic", "--rules-version", "synthetic",
            "--observed-at", "2026-01-01T00:00:00Z", "--output-dir", str(bundle),
        ])
        self.assertEqual(code, 3, err)
        ident = manifest["requests"][0]["candidate_id"]
        prepared = load_prepared_assessment(bundle, KEY)
        binding = bind_candidate_source(prepared, ident, KEY, encode_context(graph), LineRange(A, 50, 50))
        for role in ParticipantRole:
            prompt = binding.prompt(role, "synthetic-" + role.value)
            for fragment in (b"API_LINE_050", b"CALLER_LINE_008", b"CALLEE_LINE_018", b"DEPENDENCY_LINE_028"):
                self.assertIn(fragment, prompt)
            for forbidden in (b"ISOLATED_LINE", b"PRIVATE-REMOVED", b"codegraph"):
                self.assertNotIn(forbidden, prompt)
        self.output.write_bytes(encode_context(graph))
        with patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter") as client:
            code, preview, err = self.invoke([
                "assessment-run", "--run-dir", str(bundle), "--candidate", ident,
                "--source-context", str(self.output), "--source-location", f"{A}:50-50", "--dry-run",
            ])
        self.assertEqual(code, 0, err)
        self.assertEqual(preview["planned_sessions"], 3)
        client.assert_not_called()
