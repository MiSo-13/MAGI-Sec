"""CLI compatibility and shared detector/sealed-document regression coverage."""

from contextlib import redirect_stderr, redirect_stdout
import hmac
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.artifact_codec import canonical_json, keyed_digest, sha256_hex
from magi_sec.adapters.artifact_scope import parse_artifact_scope
from magi_sec.adapters.source_snapshot import create_source_snapshot, encode_snapshot
from magi_sec.cli import build_parser, main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
KEY = bytes(range(32))


class CommandBoundaryTests(unittest.TestCase):
    def invoke(self, args):
        out, err = StringIO(), StringIO()
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}), \
                redirect_stdout(out), redirect_stderr(err):
            status = main(args)
        return status, out.getvalue(), err.getvalue()

    def test_registry_keeps_all_existing_commands(self):
        expected = (
            "review", "install-skill", "run", "assessment-run", "benchmark-run", "doctor",
            "nuclei-import", "source-snapshot", "source-snapshot-verify", "source-snapshot-compare", "source-graph-stage",
            "source-context", "source-review-plan", "source-discover-run", "scan-import",
            "scanner-lab", "advisory-check", "assessment-prepare", "assessment-collect",
            "assessment-compare", "assessment-sarif", "assessment-handoff", "assessment-policy", "assessment-start", "assessment-status", "assessment-revision-check", "benchmark-prepare", "benchmark-evaluate",
            "source-benchmark-prepare", "source-benchmark-evaluate", "profile-init",
        )
        parser = build_parser()
        action = next(a for a in parser._actions if a.dest == "command")
        self.assertEqual(tuple(action.choices), expected)
        for name in expected:
            with self.subTest(command=name), redirect_stdout(StringIO()):
                with self.assertRaises(SystemExit) as exc:
                    parser.parse_args([name, "--help"])
                self.assertEqual(exc.exception.code, 0)

    def test_scan_import_matches_sealed_preparation_for_every_detector(self):
        sources = json.loads((EXAMPLES / "assessment-plan.json").read_bytes())["sources"]
        source_review = {
            "source_id": "proposal", "tool": "source-review",
            "input": "source-review/candidates.json", "scope": "source-review/scope.json",
            "engine_version": "synthetic-model", "rules_version": "synthetic-review",
            "observed_at": "2026-01-01T00:00:00Z",
        }
        sources.append(source_review)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = EXAMPLES / "source-review/project"
            scope = parse_artifact_scope((EXAMPLES / source_review["scope"]).read_bytes(), "source")
            inventory = create_source_snapshot(project, ["src/example.py"], scope, KEY)
            snapshot = root / "inventory.json"
            snapshot.write_bytes(encode_snapshot(inventory))
            sources.append(dict(source_review, source_id="anchored", source_snapshot=str(snapshot),
                                snapshot_root=str(project)))
            for item in sources:
                with self.subTest(source=item["source_id"]):
                    source = {k: v for k, v in item.items() if k not in ("source_id", "advisory")}
                    source["input"] = str(EXAMPLES / source["input"])
                    source["scope"] = str(EXAMPLES / source["scope"])
                    options = [arg for k, v in source.items() for arg in (f"--{k.replace('_', '-')}", v)]
                    scan_status, scan_report, errors = self.invoke(["scan-import", *options])
                    self.assertIn(scan_status, (0, 3), errors)
                    destination = root / item["source_id"]
                    status, manifest, errors = self.invoke([
                        "assessment-prepare", "--assessment-id", "parity", "--round-id", "round-1",
                        "--source-id", item["source_id"], "--output-dir", str(destination), *options,
                    ])
                    self.assertEqual(status, scan_status, errors)
                    entry = json.loads(manifest)["sources"][0]
                    self.assertIn(entry["state"], ("IMPORTED", "IMPORTED_WITH_WARNINGS"))
                    self.assertEqual(scan_report.encode("ascii"),
                                     (destination / "sources" / f"{item['source_id']}.json").read_bytes())

    def test_canonical_seal_remains_domain_separated_and_deterministic(self):
        data = {"z": [True, None], "a": "한글"}
        expected = b'{"a":"\\ud55c\\uae00","z":[true,null]}'
        self.assertEqual(canonical_json(data), expected)
        self.assertEqual(canonical_json(dict(reversed(list(data.items())))), expected)
        self.assertEqual(sha256_hex(b"abc"),
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        for domain in (b"assessment-manifest/1", b"assessment-report/1", b"magi-source-review-plan/1"):
            self.assertEqual(keyed_digest(KEY, domain, expected),
                             hmac.digest(KEY, domain + b"\0" + expected, "sha256").hex())
        self.assertNotEqual(keyed_digest(KEY, b"assessment-manifest/1", expected),
                            keyed_digest(KEY, b"assessment-report/1", expected))
        with self.assertRaises(ValueError):
            canonical_json({"invalid": float("nan")})
