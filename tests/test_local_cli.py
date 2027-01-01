"""Adapter control gates and bounded subprocess behavior without provider calls."""

import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from magi_sec.adapters.local_cli import (
    CODEX_DISABLED, CODEX_HELP, CLAUDE_HELP, LocalCLIAdapter, ProbeResult,
    _claude_verdict, _parse_version, build_prompt, client_arguments,
)
from magi_sec.adapters.process import ProcessResult, bounded_process
from magi_sec.adapters.sandbox import NativeExecutableCheck, PRIVATE_ENV, sandbox_argv
from magi_sec.application.execution import Client, ParticipantConfig
from magi_sec.application.review import parse_request
from magi_sec.domain.models import AssessmentState, ParticipantRole

EXAMPLE = Path(__file__).resolve().parents[1] / "examples/manual-review/request.json"
REQUEST = parse_request(EXAMPLE.read_bytes())
ROLE = ParticipantRole.ANALYZER


class LocalCLITests(unittest.TestCase):
    def adapter(self, client=Client.CODEX, consent=True):
        with patch("magi_sec.adapters.local_cli.inspect_native_executable",
                   side_effect=lambda name, selected=None: NativeExecutableCheck(Path(f"/trusted/{name}"))):
            return LocalCLIAdapter(client, allow_provider_transfer=consent, timeout=5)

    def test_no_consent_no_process(self):
        adapter = self.adapter(consent=False)
        with patch.object(adapter, "_invoke") as invoke:
            result = adapter.run(REQUEST, ROLE, "fake-id", ParticipantConfig(Client.CODEX))
        self.assertEqual(result.state, AssessmentState.UNAVAILABLE)
        invoke.assert_not_called()

    def test_missing_credentials_no_process(self):
        adapter = self.adapter()
        with patch.dict(os.environ, {}, clear=True), patch.object(adapter, "_invoke") as invoke:
            result = adapter.run(REQUEST, ROLE, "fake-id", ParticipantConfig(Client.CODEX))
        self.assertEqual(result.state, AssessmentState.AUTH_FAILED)
        invoke.assert_not_called()

    def test_missing_client_or_bubblewrap_does_not_fallback(self):
        adapter = self.adapter()
        adapter.launcher = None
        with patch.object(adapter, "_invoke") as invoke:
            result = adapter.run(REQUEST, ROLE, "fake-id", ParticipantConfig(Client.CODEX))
        self.assertEqual(result.state, AssessmentState.UNAVAILABLE)
        invoke.assert_not_called()

    def test_prompt_contains_only_request_and_assigned_identity(self):
        prompt = build_prompt(REQUEST, ROLE, "assigned-id").decode()
        self.assertIn("assigned-id", prompt)
        self.assertIn("MAGI-01", prompt)
        self.assertNotIn("MAGI-02", prompt)
        self.assertIn("source-note", prompt)
        self.assertNotIn(str(EXAMPLE), prompt)

    def test_sandbox_paths_and_network_modes(self):
        isolated = sandbox_argv(Path("/trusted/bwrap"), Path("/trusted/codex"), ["--version"])
        live = sandbox_argv(Path("/trusted/bwrap"), Path("/trusted/codex"), ["--version"],
                            provider_network=True)
        self.assertIn("--unshare-net", isolated)
        self.assertNotIn("--unshare-net", live)
        for flag in ("--unshare-pid", "--unshare-user", "--die-with-parent", "--cap-drop"):
            self.assertIn(flag, live)
        self.assertNotIn(str(Path.home()), live)
        self.assertNotIn(str(EXAMPLE.parent), live)
        self.assertEqual(live[-2:], ["/magi/client", "--version"])

    def test_client_commands_forbid_tools_and_history(self):
        codex = client_arguments(Client.CODEX, "gpt-test")
        self.assertIn("read-only", codex)
        self.assertIn("--ephemeral", codex)
        self.assertIn("--ignore-user-config", codex)
        self.assertEqual(codex.count("--disable"), len(CODEX_DISABLED))
        self.assertNotIn("--dangerously-bypass-approvals-and-sandbox", codex)
        self.assertIn('web_search="disabled"', codex)
        claude = client_arguments(Client.CLAUDE, "sonnet")
        self.assertEqual(claude[claude.index("--tools") + 1], "")
        self.assertEqual(claude[claude.index("--disallowedTools") + 1], "*")
        self.assertIn("--no-session-persistence", claude)
        self.assertIn("--strict-mcp-config", claude)
        self.assertNotIn("--dangerously-skip-permissions", claude)

    def test_version_bounds(self):
        self.assertEqual(_parse_version(Client.CODEX, b"codex-cli 0.172.0-alpha.2\n"), "0.172.0-alpha.2")
        self.assertIsNone(_parse_version(Client.CODEX, b"codex-cli 0.100.0"))
        self.assertEqual(_parse_version(Client.CLAUDE, b"2.1.268 (Claude Code)"), "2.1.268")
        self.assertIsNone(_parse_version(Client.CLAUDE, b"unrecognized"))

    def test_codex_probe_requires_actual_toggle_names(self):
        adapter = self.adapter()
        results = [
            ProcessResult(0, b"codex-cli 0.172.0"),
            ProcessResult(0, " ".join(CODEX_HELP).encode()),
            ProcessResult(0, b"--no-daemon --ask-for-approval"),
            ProcessResult(0, b"shell_tool stable true"),
        ]
        with patch.object(adapter, "_invoke", side_effect=results):
            result = adapter.probe()
        self.assertFalse(result.ready)
        self.assertEqual(result.diagnostic, "required_codex_controls_unavailable")
        self.assertEqual(result.failed_stage, "codex_features")
        self.assertEqual(result.detail, "missing_controls")
        self.assertEqual(result.missing_controls, tuple(name for name in CODEX_DISABLED if name != "shell_tool"))

    def test_probe_reports_exact_missing_flag_not_prefix(self):
        adapter = self.adapter(Client.CLAUDE)
        help_text = " ".join(flag if flag != "--tools" else "--tools-legacy" for flag in CLAUDE_HELP)
        with patch.object(adapter, "_invoke", side_effect=[
                ProcessResult(0, b"2.1.268 (Claude Code)"), ProcessResult(0, help_text.encode())]):
            result = adapter.probe()
        self.assertFalse(result.ready)
        self.assertEqual(result.failed_stage, "client_help")
        self.assertEqual(result.missing_controls, ("--tools",))

    def test_failed_global_help_stops_before_feature_probe(self):
        adapter = self.adapter()
        results = [
            ProcessResult(0, b"codex-cli 0.172.0"),
            ProcessResult(0, " ".join(CODEX_HELP).encode()),
            ProcessResult(0, b"--no-daemon-extra --ask-for-approval"),
        ]
        with patch.object(adapter, "_invoke", side_effect=results) as invoke:
            result = adapter.probe()
        self.assertFalse(result.ready)
        self.assertEqual(result.failed_stage, "codex_global_help")
        self.assertEqual(result.missing_controls, ("--no-daemon",))
        self.assertEqual(invoke.call_count, 3)

    def test_probe_failure_does_not_expose_process_output_or_arbitrary_error(self):
        for error, expected in (("timeout", "timeout"), ("output_limit", "output_limit"),
                                (None, "nonzero_exit"), ("private-error-text", "unexpected_process_error")):
            adapter = self.adapter()
            with self.subTest(error=error), patch.object(adapter, "_invoke",
                    return_value=ProcessResult(1, b"private-output", error)) as invoke:
                result = adapter.probe()
                self.assertEqual(result.failed_stage, "version")
                self.assertEqual(result.detail, expected)
                self.assertEqual(result.diagnostic, "sandbox_or_version_probe_failed")
                self.assertNotIn("private-", repr(result))
                invoke.assert_called_once()

    def test_probe_passes_claude_only_when_required_options_present(self):
        adapter = self.adapter(Client.CLAUDE)
        results = [ProcessResult(0, b"2.1.268 (Claude Code)"),
                   ProcessResult(0, " ".join(CLAUDE_HELP).encode())]
        with patch.object(adapter, "_invoke", side_effect=results):
            self.assertTrue(adapter.probe().ready)

    def test_credentials_are_scoped_and_never_in_arguments(self):
        adapter = self.adapter()
        with patch.dict(os.environ, {
            "CODEX_API_KEY": "synthetic-codex-key", "ANTHROPIC_API_KEY": "synthetic-claude-key",
            "HTTP_PROXY": "synthetic-proxy", "OTHER_SECRET": "synthetic-secret",
        }, clear=True), patch.object(adapter, "probe", return_value=ProbeResult(True, "0.172.0")), \
                patch("magi_sec.adapters.local_cli.bounded_process", return_value=ProcessResult(0, b"{}")) as process:
            result = adapter.run(REQUEST, ROLE, "fake-id", ParticipantConfig(Client.CODEX))
        self.assertEqual(result.state, AssessmentState.COMPLETED)
        args, kwargs = process.call_args
        self.assertEqual(kwargs["env"], {**PRIVATE_ENV, "CODEX_API_KEY": "synthetic-codex-key"})
        self.assertNotIn("synthetic-codex-key", args[0])
        self.assertNotIn(b"synthetic-codex-key", kwargs["stdin"])
        self.assertEqual(kwargs["timeout"], 5)

    def test_failed_timeout_oversize_and_secret_output_are_not_votes(self):
        for process, state in (
            (ProcessResult(None, error="timeout"), AssessmentState.TIMEOUT),
            (ProcessResult(None, error="output_limit"), AssessmentState.INVALID),
            (ProcessResult(1), AssessmentState.FAILED),
            (ProcessResult(0, b"synthetic-key"), AssessmentState.INVALID),
            (ProcessResult(0, b'{"rationale":"synthetic\\u002dkey"}'), AssessmentState.INVALID),
        ):
            with self.subTest(state=state):
                adapter = self.adapter()
                with patch.dict(os.environ, {"OPENAI_API_KEY": "synthetic-key"}, clear=True), \
                        patch.object(adapter, "probe", return_value=ProbeResult(True, "0.172.0")), \
                        patch.object(adapter, "_invoke", return_value=process):
                    result = adapter.run(REQUEST, ROLE, "id", ParticipantConfig(Client.CODEX))
                self.assertEqual(result.state, state)
                self.assertIsNone(result.verdict)

    def test_batch_deadline_caps_every_subprocess_and_prevents_later_launch(self):
        adapter = self.adapter()
        adapter.deadline = 101.5
        with patch("magi_sec.adapters.local_cli.time.monotonic", return_value=100.0), \
                patch("magi_sec.adapters.local_cli.bounded_process", return_value=ProcessResult(0)) as process:
            adapter._invoke(["--version"])
            self.assertEqual(process.call_args.kwargs["timeout"], 1.5)
        with patch("magi_sec.adapters.local_cli.time.monotonic", return_value=102.0), \
                patch("magi_sec.adapters.local_cli.bounded_process") as process:
            self.assertEqual(adapter._invoke(["--version"]).error, "timeout")
            process.assert_not_called()

    def test_deadline_expiring_during_probe_prevents_inference(self):
        adapter = self.adapter()
        adapter.deadline = 101.0
        with patch.dict(os.environ, {"CODEX_API_KEY": "synthetic-key"}, clear=True), \
                patch.object(adapter, "probe", return_value=ProbeResult(True, "0.172.0")), \
                patch("magi_sec.adapters.local_cli.time.monotonic", return_value=102.0), \
                patch.object(adapter, "_invoke") as invoke:
            result = adapter.run(REQUEST, ROLE, "id", ParticipantConfig(Client.CODEX))
        self.assertEqual(result.state, AssessmentState.TIMEOUT)
        self.assertEqual(result.diagnostic, "batch_deadline")
        invoke.assert_not_called()

    def test_claude_only_accepts_successful_structured_output(self):
        envelope = {"type": "result", "subtype": "success", "is_error": False,
                    "structured_output": {"verdict": "ABSTAIN"}}
        self.assertEqual(json.loads(_claude_verdict(json.dumps(envelope).encode())), {"verdict": "ABSTAIN"})
        for bad in (dict(envelope, is_error=True), dict(envelope, structured_output=None), {"result": "{}"}):
            self.assertIsNone(_claude_verdict(json.dumps(bad).encode()))
        self.assertIsNone(_claude_verdict(b'{"type":"result","type":"result"}'))


@unittest.skipUnless(sys.platform == "linux", "Linux process transport")
class ProcessTests(unittest.TestCase):
    def test_reads_stdin_and_only_returns_stdout(self):
        result = bounded_process(
            [sys.executable, "-c", "import sys; print(sys.stdin.read()); print('secret', file=sys.stderr)"],
            stdin=b"fixture", env={}, timeout=3,
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), b"fixture")

    def test_timeout_stops_process(self):
        result = bounded_process(
            [sys.executable, "-c", "import time; time.sleep(10)"], stdin=b"", env={}, timeout=0.1,
        )
        self.assertEqual(result.error, "timeout")

    def test_output_cap_includes_stderr(self):
        result = bounded_process(
            [sys.executable, "-c", "import sys; sys.stderr.write('x'*100000)"],
            stdin=b"", env={}, timeout=3, max_output=1000,
        )
        self.assertEqual(result.error, "output_limit")
        self.assertEqual(result.stdout, b"")
