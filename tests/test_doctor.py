"""Offline operator diagnostics without provider calls or secret output."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.local_cli import CLAUDE_HELP, CODEX_DISABLED, CODEX_HELP
from magi_sec.adapters.process import ProcessResult
from magi_sec.adapters.sandbox import (
    NativeExecutableCheck, PRIVATE_ENV, inspect_native_executable, native_executable,
)
from magi_sec.cli import main


class ResolutionTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "POSIX executable permissions")
    def test_explicit_paths_are_classified_without_execution(self):
        with tempfile.TemporaryDirectory() as tmp, patch("magi_sec.adapters.sandbox.sys.platform", "linux"):
            root = Path(tmp)
            path = root / "local-client"
            path.write_bytes(b"#!/bin/sh\nexit 0")
            self.assertEqual(inspect_native_executable("client", str(path)).detail, "not_executable")
            path.chmod(0o700)
            self.assertEqual(inspect_native_executable("client", str(path)).detail, "not_native_elf")
            self.assertIsNone(native_executable("client", str(path)))
            # ELF marker is just the existing header test, not a trust or execution check.
            path.write_bytes(b"\x7fELFsynthetic")
            result = inspect_native_executable("client", str(path))
            self.assertEqual(result.path, path.resolve())
            self.assertIsNone(result.detail)
            self.assertEqual(native_executable("client", str(path)), path.resolve())
            self.assertEqual(inspect_native_executable("client", str(root)).detail, "not_regular_file")
            self.assertEqual(inspect_native_executable("client", str(root / "missing")).detail, "not_found")
            self.assertEqual(inspect_native_executable("client", "invalid\0path").detail,
                             "unreadable_or_invalid_path")

    def test_unsupported_platform_does_not_search_path(self):
        with patch("magi_sec.adapters.sandbox.sys.platform", "darwin"), \
                patch("magi_sec.adapters.sandbox.shutil.which") as which:
            result = inspect_native_executable("client")
        self.assertEqual(result.detail, "unsupported_platform")
        self.assertIsNone(result.path)
        which.assert_not_called()


class DoctorTests(unittest.TestCase):
    def invoke(self, args, env, responses, *, checks=None):
        out, err = StringIO(), StringIO()
        resolver = checks or (lambda name, selected=None: NativeExecutableCheck(Path("/trusted") / name))
        with patch.dict(os.environ, env, clear=True), \
                patch("magi_sec.adapters.local_cli.inspect_native_executable", side_effect=resolver) as resolve, \
                patch("magi_sec.adapters.local_cli.bounded_process", side_effect=responses) as process, \
                redirect_stdout(out), redirect_stderr(err):
            code = main(["doctor", *args])
        raw = out.getvalue()
        self.assertEqual(err.getvalue(), "")
        for call in process.call_args_list:
            self.assertEqual(call.kwargs["env"], PRIVATE_ENV)
            self.assertEqual(call.kwargs["stdin"], b"")
            self.assertIn("--unshare-net", call.args[0])
        for value in env.values():
            if value:
                self.assertNotIn(value, raw)
        self.assertNotIn("/trusted/", raw)
        return code, json.loads(raw), resolve, process

    @staticmethod
    def claude_responses():
        return [ProcessResult(0, b"2.1.268 (Claude Code)"), ProcessResult(0, " ".join(CLAUDE_HELP).encode())]

    @staticmethod
    def codex_responses():
        return [ProcessResult(0, b"codex-cli 0.172.0"), ProcessResult(0, " ".join(CODEX_HELP).encode()),
                ProcessResult(0, b"--no-daemon --ask-for-approval"),
                ProcessResult(0, "\n".join(f"{name} stable false" for name in CODEX_DISABLED).encode())]

    def test_default_preserves_capability_only_exit_and_does_not_check_credentials(self):
        with patch("magi_sec.commands.review.has_credential_environment") as auth:
            code, data, resolve, process = self.invoke(["--client", "claude"],
                                                      {}, self.claude_responses())
        self.assertEqual(code, 0)
        self.assertEqual(set(data), {"claude"})
        self.assertTrue(data["claude"]["ready"])
        self.assertTrue(data["claude"]["requested_checks_passed"])
        self.assertEqual(data["claude"]["credential_state"], "NOT_CHECKED")
        self.assertFalse(data["claude"]["hosted_inference_tested"])
        self.assertEqual(data["claude"]["next_action"], "CHECK_HOSTED_CONFIG_IF_NEEDED")
        self.assertEqual(process.call_count, 2)
        self.assertEqual([call.args[0] for call in resolve.call_args_list], ["claude", "bwrap"])
        auth.assert_not_called()

    def test_missing_selected_credential_is_not_hosted_ready(self):
        code, data, _, _ = self.invoke(["--client", "claude", "--check-hosted-config"],
                                      {"CODEX_API_KEY": "synthetic-other-provider"}, self.claude_responses())
        self.assertEqual(code, 2)
        result = data["claude"]
        self.assertTrue(result["ready"])
        self.assertFalse(result["requested_checks_passed"])
        self.assertEqual(result["credential_state"], "MISSING")
        self.assertEqual(result["next_action"], "CONFIGURE_PROVIDER_ENVIRONMENT")

    def test_codex_fallback_credential_presence_and_no_live_inference(self):
        code, data, _, process = self.invoke(["--client", "codex", "--check-hosted-config"],
            {"CODEX_API_KEY": "", "OPENAI_API_KEY": "synthetic-fallback"}, self.codex_responses())
        self.assertEqual(code, 0)
        result = data["codex"]
        self.assertEqual(result["credential_state"], "PRESENT_UNVERIFIED")
        self.assertFalse(result["hosted_inference_tested"])
        self.assertTrue(result["requested_checks_passed"])
        self.assertEqual(process.call_count, 4)

    def test_both_selected_credential_states_are_independent(self):
        code, data, _, _ = self.invoke(["--client", "both", "--check-hosted-config"],
            {"ANTHROPIC_API_KEY": "synthetic-claude"}, self.codex_responses() + self.claude_responses())
        self.assertEqual(code, 2)
        self.assertEqual(data["codex"]["credential_state"], "MISSING")
        self.assertEqual(data["claude"]["credential_state"], "PRESENT_UNVERIFIED")

    def test_native_wrapper_and_sandbox_failure_have_actionable_diagnostics(self):
        for target, detail, stage, action in [
            ("codex", "not_native_elf", "client_resolution", "SELECT_TRUSTED_NATIVE_CLIENT"),
            ("bwrap", "not_found", "sandbox_resolution", "VERIFY_APPROVED_BUBBLEWRAP_INSTALLATION"),
        ]:
            def resolve(name, selected=None):
                return (NativeExecutableCheck(None, detail) if name == target
                        else NativeExecutableCheck(Path("/trusted") / name))
            with self.subTest(target=target):
                code, data, _, process = self.invoke(["--client", "codex"], {}, [], checks=resolve)
                self.assertEqual(code, 2)
                result = data["codex"]
                self.assertEqual(result["failed_stage"], stage)
                self.assertEqual(result["detail"], detail)
                self.assertEqual(result["next_action"], action)
                self.assertFalse(result["ready"])
                process.assert_not_called()

    def test_probe_timeout_never_retries_with_weaker_isolation(self):
        code, data, _, process = self.invoke(["--client", "codex"], {},
                [ProcessResult(None, b"private-probe-output", "timeout")])
        self.assertEqual(code, 2)
        result = data["codex"]
        self.assertEqual(result["failed_stage"], "version")
        self.assertEqual(result["detail"], "timeout")
        self.assertEqual(result["next_action"], "VERIFY_ISOLATION_AND_CLIENT_PROBE")
        process.assert_called_once()
