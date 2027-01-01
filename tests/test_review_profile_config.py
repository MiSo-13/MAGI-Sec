"""Strict reusable profiles, without reading credentials or launching clients."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.review_profile_config import (
    PROFILE_SCHEMA, load_review_profile, parse_review_profile,
)
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.execution import Client
from magi_sec.application.review import ReviewInputError
from magi_sec.application.review_profiles import PROFILES
from magi_sec.cli import main

KEY = bytes(range(32))
MINIMAL = {"schema_version": PROFILE_SCHEMA, "profile_id": "personal-review", "base_mode": "light"}


class ProfileConfigTests(unittest.TestCase):
    def parse(self, obj):
        return parse_review_profile(json.dumps(obj).encode())

    def test_inherit_mode_defaults_and_normalize_fingerprint(self):
        minimal = self.parse(MINIMAL)
        self.assertEqual(minimal.budgets, PROFILES["light"])
        self.assertEqual(minimal.selection, "triage")
        self.assertEqual(minimal.client, Client.CODEX)
        self.assertEqual(self.parse(minimal.document()).reference(KEY), minimal.reference(KEY))
        changed = self.parse(MINIMAL | {"budgets": {"max_sessions": 6}})
        self.assertEqual(changed.budgets.max_sessions, 6)
        self.assertEqual(changed.budgets.source_bytes, PROFILES["light"].source_bytes)
        self.assertNotEqual(changed.reference(KEY), minimal.reference(KEY))
        self.assertNotEqual(minimal.reference(KEY), minimal.reference(bytes(reversed(KEY))))
        deep = self.parse(MINIMAL | {"base_mode": "deep"})
        self.assertEqual(deep.selection, "all")
        self.assertEqual(deep.budgets, PROFILES["deep"])

    def test_validate_nested_fields_types_and_all_bounds(self):
        for mutation in (
            {"schema_version": "magi-review-profile/2"}, {"profile_id": "../private"},
            {"base_mode": []}, {"selection": "drop-unreviewed"},
            {"client": "unexpected"}, {"roles": {"analyzer": "both"}},
            {"roles": {"fourth": "codex"}}, {"models": {"codex": "--invalid"}},
            {"models": {"codex": None}}, {"models": {"unknown": "model"}},
            {"budgets": {"max_sessions": 301}}, {"budgets": {"max_sessions": 2}},
            {"budgets": {"max_sessions": True}}, {"budgets": {"max_seconds": 3601}},
            {"budgets": {"session_timeout": 301}}, {"budgets": {"source_bytes": 32769}},
            {"budgets": {"diff_lines": -1}}, {"budgets": {"review_lines": 51}},
            {"budgets": {"prompt_bytes": 0}}, {"budgets": {"unknown": 1}},
            {"budgets": {"max_seconds": 1.0}}, {"budgets": None},
            {"allow_provider_transfer": True}, {"approved_context": "PRIVATE"},
            {"scope": "PRIVATE"}, {"quorum": 1}, {"codex_bin": "PRIVATE"},
            {"api_key": "PRIVATE"}, {"command": "PRIVATE"}, {"run_dir": "PRIVATE"},
        ):
            with self.subTest(mutation=mutation), self.assertRaises((DetectorInputError, ReviewInputError)):
                self.parse(MINIMAL | mutation)
        for raw in (b'{"schema_version":"magi-review-profile/1","profile_id":"a","profile_id":"b","base_mode":"light"}',
                    b'{"schema_version":"magi-review-profile/1","profile_id":"a","base_mode":"light","budgets":{"max_sessions":NaN}}',
                    b"[" + b" " * 65536 + b"]"):
            with self.subTest(raw=raw[:40]), self.assertRaises(ReviewInputError):
                parse_review_profile(raw)

    def test_explicit_regular_file_only(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "profile.json"
            path.write_text(json.dumps(MINIMAL))
            self.assertEqual(load_review_profile(path).profile_id, MINIMAL["profile_id"])
            link = Path(temp) / "link.json"
            link.symlink_to(path)
            with self.assertRaises((OSError, ReviewInputError)):
                load_review_profile(link)
            path.write_bytes(b"x" * (65536 + 1))
            with self.assertRaises(ReviewInputError):
                load_review_profile(path)

    def test_create_starter_offline_no_overwrite_or_key(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "profile.json"
            args = ["profile-init", "--mode", "deep", "--client", "claude",
                    "--profile-id", "my-team", "--output", str(path)]
            out, err = StringIO(), StringIO()
            with patch.dict(os.environ, {}, clear=True), redirect_stdout(out), redirect_stderr(err), \
                    patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter") as client:
                self.assertEqual(main(args), 0, err.getvalue())
                old = path.read_bytes()
                self.assertEqual(main(args), 2)
                client.assert_not_called()
            self.assertEqual(path.read_bytes(), old)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            config = load_review_profile(path)
            self.assertEqual((config.profile_id, config.client, config.base_mode), ("my-team", Client.CLAUDE, "deep"))
            self.assertEqual(config.budgets, PROFILES["deep"])
            self.assertNotIn(str(path), out.getvalue() + err.getvalue())
