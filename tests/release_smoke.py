"""Manual offline acceptance of an installed distribution (Linux, Windows, macOS).

Run with the target virtual environment's Python, from the extracted sdist:
    python tests/release_smoke.py
Not collected by the default unittest discovery pattern.
"""

import json
import os
from collections import Counter
from pathlib import Path
import secrets
import subprocess
import sys
import sysconfig
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1]


class ReleaseSmokeTest(unittest.TestCase):
    def test_installed_cli_end_to_end(self):
        self.assertTrue(sys.platform.startswith("linux") or sys.platform in ("win32", "darwin"),
                        "Offline release validation is defined for Linux, Windows and macOS")
        if os.name == "posix":
            self.addCleanup(os.umask, os.umask(0o077))
        entrypoint = "magi-sec.exe" if os.name == "nt" else "magi-sec"
        cli = Path(sysconfig.get_path("scripts")) / entrypoint
        self.assertTrue(cli.is_file(), "Install the wheel into this virtual environment first")
        with tempfile.TemporaryDirectory(prefix="magi-release-") as directory:
            work = Path(directory)
            project = work / "project"
            project.mkdir()
            # Do not inherit credentials, PYTHONPATH, client config or the
            # operator's HMAC key. All inputs/outputs are disposable fixtures.
            env = {"PATH": os.defpath, "HOME": directory, "LANG": "C",
                   "PYTHONUTF8": "1", "MAGI_EVIDENCE_HMAC_KEY": secrets.token_hex(32)}
            if os.name == "nt":
                # A Windows child needs its OS root for process initialization.
                # Retain only the system path, not the user's provider env.
                env["SystemRoot"] = os.environ["SystemRoot"]
                env.update(USERPROFILE=directory, TEMP=directory, TMP=directory)

            def command(*args, expect=0, output=None, json_output=True):
                result = subprocess.run([str(cli), *map(str, args)], cwd=work, env=env,
                                        capture_output=True, text=True, encoding="utf-8", timeout=30, check=False)
                self.assertEqual(result.returncode, expect, f"{args[0]}: {result.stderr[:400]}")
                if output is not None:
                    output.write_text(result.stdout, encoding="utf-8")
                return json.loads(result.stdout) if json_output else result.stdout

            self.assertIn("assessment-start", command("--help", json_output=False))
            self.assertTrue(command("--version", json_output=False).startswith("magi-sec "))
            install = ("install-skill", "--project", project, "--client", "both", "--skill", "all")
            command(*install, json_output=False)
            skills = sorted(SOURCE.joinpath("skills").glob("*/SKILL.md"))
            self.assertEqual(len(skills), 4)
            for client in (".agents", ".claude"):
                for skill in skills:
                    for file in skill.parent.rglob("*.md"):
                        actual = project / client / "skills" / file.relative_to(SOURCE / "skills")
                        self.assertEqual(actual.read_bytes(), file.read_bytes())
            repeated = command(*install, json_output=False)
            self.assertEqual(repeated.count("unchanged"), 2 * len(skills))
            conflict = project / ".claude/skills/magi-review/SKILL.md"
            conflict.write_text("operator-owned synthetic skill", encoding="utf-8")
            command(*install, expect=2, json_output=False)
            self.assertEqual(conflict.read_text(encoding="utf-8"), "operator-owned synthetic skill")

            bundle = work / "bundle"
            start = command("assessment-start", "--plan", SOURCE / "examples/assessment-plan.json",
                            "--output-dir", bundle, "--mode", "light")
            self.assertEqual((len(start["sources"]), start["candidate_count"]), (6, 8))
            self.assertEqual(start["provider_sessions_started"], 0)
            for mode, client, sessions in (("light", "codex", 9), ("deep", "claude", 24)):
                preview = command("assessment-run", "--run-dir", bundle, "--mode", mode,
                                  "--client", client, "--dry-run")
                self.assertEqual(preview["planned_sessions"], sessions)
                self.assertEqual(preview["prompt_workload"]["planned"]["role_sessions"], sessions)
            before = command("assessment-status", "--run-dir", bundle, expect=3)
            self.assertEqual(before["participant_states"]["UNAVAILABLE"], 24)

            # These are deliberately simulated verdict files, not independent
            # agent outputs or evidence that any weakness is real.
            for path in sorted((bundle / "requests").glob("*.json")):
                request = json.loads(path.read_text(encoding="utf-8"))
                for index, role in enumerate(("MAGI-01", "MAGI-02", "MAGI-03")):
                    verdict = {
                        "schema_version": "magi-participant-verdict/1", "scope_id": request["scope_id"],
                        "candidate_id": request["candidate_id"], "round_id": request["round_id"], "role": role,
                        "run_id": f"fixture-{request['candidate_id']}-{role}",
                        "verdict": "VULNERABLE" if index < 2 else "NOT_DETECTED",
                        "rationale": "Synthetic CLI acceptance fixture only.",
                        "evidence_ids": [row["evidence_id"] for row in request["observations"]],
                        "checks_attempted": [], "limitations": ["No real model or vulnerability verification."],
                    }
                    destination = bundle / "verdicts" / role / path.name
                    destination.write_text(json.dumps(verdict), encoding="utf-8")
            report = work / "report.json"
            collected = command("assessment-collect", "--run-dir", bundle, output=report)
            self.assertEqual(Counter(row["status"] for row in collected["findings"]), {"POTENTIAL": 8})
            self.assertEqual(collected["coverage"], "NOT_ATTESTED")
            after = command("assessment-status", "--run-dir", bundle, "--report", report)
            self.assertEqual(after["participant_states"]["COMPLETED"], 24)
            markdown = command("assessment-collect", "--run-dir", bundle, "--format", "markdown",
                               output=work / "report.md", json_output=False)
            self.assertIn("POTENTIAL", markdown)
            handoff = command("assessment-handoff", "--report", report, "--run-dir", bundle,
                              "--output", work / "handoff.json")
            self.assertEqual(handoff["candidate_count"], 8)
            sarif = work / "findings.sarif"
            command("assessment-sarif", "--report", report, "--output", sarif)
            self.assertEqual(len(json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]), 8)

            for side in ("baseline", "current"):
                command("assessment-prepare", "--plan", SOURCE / f"examples/assessment-retest-{side}.json",
                        "--output-dir", work / side)
                command("assessment-collect", "--run-dir", work / side, expect=3, output=work / f"{side}.json")
            compared = command("assessment-compare", "--baseline", work / "baseline.json",
                               "--current", work / "current.json", expect=3)
            self.assertEqual(compared["counts"]["changes"], {
                "NEWLY_OBSERVED": 1, "PERSISTING_CANDIDATE": 1,
                "NOT_REOBSERVED": 1, "COMPARISON_UNAVAILABLE": 0,
            })
            self.assertEqual(compared["counts"]["verified_remediations"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
