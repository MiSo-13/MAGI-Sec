"""Git patch selection, current-byte verification and partial discovery."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.artifact_scope import parse_artifact_scope
from magi_sec.adapters.git_diff_context import MAX_DIFF_BYTES, build_git_diff_context, parse_git_diff
from magi_sec.adapters.local_cli import StructuredResult
from magi_sec.adapters.source_context import build_source_context, encode_context, load_source_context, LineRange
from magi_sec.adapters.source_discovery import discovery_prompt, normalize_discovery_response
from magi_sec.adapters.source_snapshot import create_source_snapshot, encode_snapshot, _read_file
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.cli import main
from magi_sec.domain.models import AssessmentState

KEY = bytes(range(32))
SCOPE = Path(__file__).resolve().parents[1] / "examples/source-review/scope.json"
SOURCE = "src/example.py"
OTHER = "src/control.py"


def patch_file(path: str, hunk: bytes) -> bytes:
    return (f"diff --git a/{path} b/{path}\nindex 1234567..7654321 100644\n"
            f"--- a/{path}\n+++ b/{path}\n").encode() + hunk


CHANGE = patch_file(SOURCE, b"@@ -5 +5 @@\n-PRIVATE-REMOVED\n+line5\n")


@unittest.skipUnless(sys.platform.startswith("linux"), "source snapshots require Linux")
class GitDiffContextTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.project = self.root / "project"
        (self.project / "src").mkdir(parents=True)
        self.source = (b"PRIVATE-OUTSIDE\nline2\nline3\nline4\nline5\nline6\nline7\nline8\n"
                       b"PRIVATE-TAIL\n")
        (self.project / SOURCE).write_bytes(self.source)
        (self.project / OTHER).write_bytes(b"PRIVATE-OTHER\n")
        (self.project / "src/unlisted.py").write_bytes(b"PRIVATE-UNLISTED\n")
        self.scope = parse_artifact_scope(SCOPE.read_bytes(), "source")
        self.snapshot_path = self.root / "snapshot.json"
        self.snapshot((SOURCE, OTHER))
        self.patch_path = self.root / "change.diff"
        self.patch_path.write_bytes(CHANGE)
        self.output = self.root / "context.json"

    def snapshot(self, paths):
        snapshot = create_source_snapshot(self.project, paths, self.scope, KEY)
        self.snapshot_path.write_bytes(encode_snapshot(snapshot))
        return snapshot

    def build(self, raw=CHANGE, **kwargs):
        return build_git_diff_context(raw, self.snapshot_path.read_bytes(), self.project, self.scope, KEY, **kwargs)

    def invoke(self, args):
        out, err = StringIO(), StringIO()
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}), \
                redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def args(self, *extra):
        return ["source-context", "--project-root", str(self.project), "--scope", str(SCOPE),
                "--snapshot", str(self.snapshot_path), "--git-diff", str(self.patch_path),
                "--output", str(self.output), *extra]

    def test_minimized_current_bytes_and_no_diff_content_in_log(self):
        with patch("magi_sec.adapters.source_snapshot._read_file", wraps=_read_file) as reads, \
                patch("magi_sec.commands.source.LocalCLIAdapter") as client, \
                patch("subprocess.Popen", side_effect=AssertionError("Git must not run")):
            code, out, err = self.invoke(self.args("--surrounding-lines", "1"))
        self.assertEqual(code, 0, err)
        self.assertEqual(reads.call_count, 2)  # verify exactly approved inventory
        client.assert_not_called()
        summary = json.loads(out)
        context = load_source_context(self.output.read_bytes(), KEY)
        self.assertEqual([(s.path, s.start_line, s.end_line, s.source) for s in context.slices],
                         [(SOURCE, 4, 6, "line4\nline5\nline6\n")])
        self.assertLess(summary["selected_bytes"], summary["snapshot_bytes"])
        self.assertFalse(summary["complete_selection"])
        self.assertFalse(summary["diff_provenance_verified"])
        self.assertEqual(summary["coverage"], "NOT_ATTESTED")
        self.assertTrue(summary["context_written"])
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(load_source_context(encode_context(context), KEY), context)
        prompt = discovery_prompt(context)
        for forbidden in (b"PRIVATE-REMOVED", b"PRIVATE-OUTSIDE", b"PRIVATE-TAIL", b"PRIVATE-OTHER",
                          b"PRIVATE-UNLISTED", KEY.hex().encode()):
            self.assertNotIn(forbidden, prompt + out.encode() + err.encode())
        self.assertNotIn(SOURCE, out + err)
        self.assertEqual(self.patch_path.read_bytes(), CHANGE)
        self.assertEqual((self.project / SOURCE).read_bytes(), self.source)

    def test_effort_presets_adjust_git_context_and_allow_override(self):
        sizes = {}
        for mode, lines, budget in (("light", 2, 8192), ("deep", 10, 32768)):
            self.output = self.root / (mode + ".json")
            code, out, err = self.invoke(self.args("--mode", mode))
            self.assertEqual(code, 0, err)
            summary = json.loads(out)
            self.assertEqual(summary["review_profile"], mode)
            self.assertEqual(summary["surrounding_lines"], lines)
            self.assertEqual(summary["max_source_bytes"], budget)
            self.assertFalse(summary["complete_selection"])
            sizes[mode] = len(discovery_prompt(load_source_context(self.output.read_bytes(), KEY)))
        self.assertLess(sizes["light"], sizes["deep"])
        self.output = self.root / "override.json"
        code, out, err = self.invoke(self.args("--mode", "deep", "--surrounding-lines", "0"))
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["selected_lines"], 1)

    def test_changed_lines_reduce_actual_application_prompt_bytes(self):
        baseline = "".join(f"line_{n:04d}\n" for n in range(1, 501)).encode()
        (self.project / SOURCE).write_bytes(baseline)
        self.snapshot((SOURCE,))
        full = build_source_context(self.snapshot_path.read_bytes(), self.project, self.scope, KEY,
                                    (LineRange(SOURCE, 1, 500),))
        delta = patch_file(SOURCE, b"@@ -250 +250 @@\n-old\n+line_0250\n")
        context, summary = self.build(delta, surrounding_lines=3)
        self.assertEqual(summary["selected_lines"], 7)
        self.assertEqual(context.slices[0].start_line, 247)
        self.assertEqual(context.slices[0].end_line, 253)
        self.assertLess(len(discovery_prompt(context)), len(discovery_prompt(full)))
        self.assertEqual(summary["snapshot_bytes"], len(baseline))
        self.assertEqual(summary["selected_bytes"], 70)

    def test_even_entire_snapshot_selection_is_partial_for_discovery(self):
        (self.project / SOURCE).write_bytes(b"new\n")
        self.snapshot((SOURCE,))
        self.patch_path.write_bytes(patch_file(SOURCE, b"@@ -1 +1 @@\n-old\n+new\n"))
        code, out, err = self.invoke(self.args())
        self.assertEqual(code, 0, err)
        summary = json.loads(out)
        context = load_source_context(self.output.read_bytes(), KEY)
        self.assertEqual(context.selected_bytes, context.snapshot_bytes)
        self.assertFalse(context.complete_selection)
        response = json.dumps({"schema_version": "magi-source-candidates/1",
                               "state": "COMPLETED", "candidates": []}).encode()
        self.assertEqual(normalize_discovery_response(response, context)["state"], "PARTIAL")
        for client in ("codex", "claude"):
            with self.subTest(client=client), patch("magi_sec.commands.source.LocalCLIAdapter") as adapter:
                args = ["source-discover-run", "--context", str(self.output), "--client", client]
                self.assertEqual(self.invoke(args + ["--dry-run"])[0], 0)
                adapter.assert_not_called()
                adapter.return_value.run_structured.return_value = StructuredResult(
                    AssessmentState.COMPLETED, "synthetic", response)
                proposals = self.root / f"{client}.json"
                status, log, err = self.invoke(args + ["--allow-provider-transfer", "--approved-context",
                            summary["context_hmac_sha256"], "--output", str(proposals)])
                self.assertEqual(status, 3, err)
                self.assertEqual(json.loads(log)["discovery_state"], "PARTIAL")
                self.assertEqual(json.loads(proposals.read_bytes())["state"], "PARTIAL")

    def test_deletion_only_hunks_include_adjacent_surviving_lines_and_warn(self):
        raw = patch_file(SOURCE, b"@@ -1 +0,0 @@\n-PRIVATE-DELETED-FIRST\n"
                                 b"@@ -7,2 +5,0 @@\n-PRIVATE-DELETED-MIDDLE\n-line\n"
                                 b"@@ -13 +9,0 @@\n-PRIVATE-DELETED-LAST\n")
        context, summary = self.build(raw, surrounding_lines=0)
        self.assertEqual([(s.start_line, s.end_line) for s in context.slices], [(1, 1), (5, 6), (9, 9)])
        self.assertEqual(summary["diff_counts"]["deletion_only_hunks"], 3)
        self.assertTrue(summary["has_warnings"])
        self.assertNotIn(b"PRIVATE-DELETED", discovery_prompt(context))

    def test_unselected_deleted_binary_and_mode_only_files_are_counted_without_reads(self):
        raw = (CHANGE + patch_file("src/unlisted.py", b"@@ -1 +1 @@\n-old\n+PRIVATE-UNLISTED\n")
               + patch_file("outside.py", b"@@ -1 +1 @@\n-old\n+PRIVATE-OUTSIDE\n")
               + b"diff --git a/src/deleted.py b/src/deleted.py\ndeleted file mode 100644\n"
                 b"--- a/src/deleted.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-PRIVATE-DELETED\n"
               + b"diff --git a/src/blob.bin b/src/blob.bin\nindex 1234567..7654321 100644\n"
                 b"Binary files a/src/blob.bin and b/src/blob.bin differ\n"
               + b"diff --git a/src/executable.py b/src/executable.py\nold mode 100644\nnew mode 100755\n")
        self.patch_path.write_bytes(raw)
        with patch("magi_sec.adapters.source_snapshot._read_file", wraps=_read_file) as reads:
            code, out, err = self.invoke(self.args("--surrounding-lines", "0"))
        self.assertEqual(code, 3, err)
        counts = json.loads(out)["diff_counts"]
        self.assertEqual(counts["patch_files"], 6)
        for label in ("deleted_files", "out_of_scope_files", "outside_snapshot_files", "metadata_changed_files"):
            self.assertEqual(counts[label], 1)
        self.assertEqual(counts["unsupported_files"], 2)
        self.assertEqual({call.args[1] for call in reads.call_args_list}, {SOURCE, OTHER})
        self.assertNotIn("PRIVATE-", out + err)
        context = load_source_context(self.output.read_bytes(), KEY)
        self.assertEqual([s.source for s in context.slices], ["line5\n"])

    def test_no_reviewable_current_lines_does_not_create_packet(self):
        for raw in (b"", patch_file("src/unlisted.py", b"@@ -1 +1 @@\n-old\n+new\n"),
                    b"diff --git a/src/delete.py b/src/delete.py\ndeleted file mode 100644\n"
                    b"--- a/src/delete.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-old\n"):
            self.patch_path.write_bytes(raw)
            code, out, err = self.invoke(self.args())
            self.assertEqual(code, 3, err)
            summary = json.loads(out)
            self.assertFalse(summary["context_written"])
            self.assertFalse(summary["complete_selection"])
            self.assertEqual(summary["coverage"], "NOT_ATTESTED")
            self.assertFalse(self.output.exists())
        (self.project / SOURCE).write_bytes(b"")
        self.snapshot((SOURCE, OTHER))
        self.patch_path.write_bytes(patch_file(SOURCE, b"@@ -1 +0,0 @@\n-old\n"))
        code, out, err = self.invoke(self.args())
        self.assertEqual(code, 3, err)
        self.assertEqual(json.loads(out)["diff_counts"]["empty_current_files"], 1)
        self.assertFalse(self.output.exists())

    def test_drift_wrong_addition_deletion_coordinates_and_budget_fail_closed(self):
        invalid = [
            CHANGE.replace(b"+line5", b"+FORGED"),
            patch_file(SOURCE, b"@@ -50 +50 @@\n-old\n+new\n"),
            patch_file(SOURCE, b"@@ -90 +90,0 @@\n-old\n"),
        ]
        for raw in invalid:
            self.patch_path.write_bytes(raw)
            self.assertEqual(self.invoke(self.args())[0], 2)
            self.assertFalse(self.output.exists())
        self.patch_path.write_bytes(CHANGE)
        for extra in (("--max-bytes", "1"), ("--surrounding-lines", "51"), ("--surrounding-lines", "-1")):
            self.assertEqual(self.invoke(self.args(*extra))[0], 2)
            self.assertFalse(self.output.exists())
        (self.project / OTHER).write_bytes(b"changed after snapshot\n")
        self.assertEqual(self.invoke(self.args())[0], 2)
        self.assertFalse(self.output.exists())

    def test_range_limit_refuses_instead_of_truncating(self):
        (self.project / SOURCE).write_bytes(b"line\n" * 150)
        self.snapshot((SOURCE,))
        hunks = b"".join(f"@@ -{line} +{line} @@\n-old\n+line\n".encode()
                         for line in range(1, 131, 2))
        self.patch_path.write_bytes(patch_file(SOURCE, hunks))
        self.assertEqual(self.invoke(self.args("--surrounding-lines", "0"))[0], 2)
        self.assertFalse(self.output.exists())

    def test_malformed_truncated_context_overlap_and_unsafe_paths(self):
        invalid = [
            b"not a patch\n", CHANGE[:-1],
            CHANGE.replace(b"@@ -5 +5 @@", b"@@ -5 +5,2 @@"),
            CHANGE + CHANGE,
            patch_file("../secret.py", b"@@ -1 +1 @@\n-old\n+new\n"),
            patch_file(SOURCE, b"@@ -5,2 +5,2 @@\n context\n-old\n+line5\n"),
            patch_file(SOURCE, b"@@ -5 +5 @@\n-old\n+line5\n@@ -5 +5 @@\n-old\n+line5\n"),
            CHANGE.replace(b"+++ b/src/example.py", b"+++ b/src/other.py"),
            CHANGE.replace(b"--- a/src/example.py", b"--- a/./src/example.py"),
            CHANGE.replace(b"+line5", b"+line5\0"),
        ]
        for raw in invalid:
            with self.subTest(raw=raw[:50]), self.assertRaises(DetectorInputError):
                parse_git_diff(raw)
        with self.assertRaises(DetectorInputError):
            parse_git_diff(b"x" * (MAX_DIFF_BYTES + 1))

    def test_symlink_and_existing_output_refused_and_normal_options_preserved(self):
        self.output.write_bytes(b"keep")
        self.assertEqual(self.invoke(self.args())[0], 2)
        self.assertEqual(self.output.read_bytes(), b"keep")
        self.output.unlink()
        target = self.root / "patch-target"
        target.write_bytes(CHANGE)
        self.patch_path.unlink()
        self.patch_path.symlink_to(target)
        self.assertEqual(self.invoke(self.args())[0], 2)
        self.assertFalse(self.output.exists())
        args = self.args()
        offset = args.index("--git-diff")
        args[offset:offset + 2] = ["--range", SOURCE + ":5-5"]
        self.assertEqual(self.invoke(args + ["--surrounding-lines", "1"])[0], 2)
        self.assertEqual(self.invoke(args)[0], 0)
        self.assertEqual(load_source_context(self.output.read_bytes(), KEY).slices[0].source, "line5\n")

    @unittest.skipUnless(shutil.which("git"), "optional local Git fixture")
    def test_real_git_patch_spaces_unicode_crlf_no_newline_and_added_file(self):
        # The test runs Git only in a fresh synthetic repository. The adapter
        # itself never executes Git or reads repository metadata.
        paths = ("src/a space.py", "src/한글.py", "src/crlf.py", "src/final.py", "src/added.py")
        before = (b"before\nold\nafter\n", b"old\n", b"old\r\n", b"old", None)
        after = (b"before\nnew\nafter\n", b"new\n", b"new\r\n", b"new", b"added\n")
        env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(self.root),
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
               "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"}
        def git(*args):
            return subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "core.hooksPath=/dev/null",
                                   "-c", "user.name=Synthetic", "-c", "user.email=synthetic@example.invalid",
                                   "-c", "commit.gpgsign=false", *args],
                                  cwd=self.project, env=env, capture_output=True, check=True).stdout
        git("init", "-q", "--template=")
        for path, raw in zip(paths, before):
            if raw is not None:
                (self.project / path).write_bytes(raw)
        git("add", "--", *paths[:-1])
        git("commit", "-qm", "fixture")
        for path, raw in zip(paths, after):
            (self.project / path).write_bytes(raw)
        git("add", "--", *paths)
        raw = git("diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames",
                  "--unified=0", "--inter-hunk-context=0", "--src-prefix=a/", "--dst-prefix=b/", "HEAD", "--")
        self.snapshot(paths)
        context, summary = self.build(raw, surrounding_lines=0)
        self.assertEqual(summary["diff_counts"]["patch_files"], 5)
        self.assertEqual(summary["selected_files"], 5)
        self.assertFalse(summary["has_warnings"])
        self.assertEqual({s.path: s.source.encode() for s in context.slices},
                         dict(zip(paths, (b"new\n", b"new\n", b"new\r\n", b"new", b"added\n"))))
