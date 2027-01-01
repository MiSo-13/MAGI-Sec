"""Project-local skill installation cannot overwrite user skills."""

from pathlib import Path
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.cli import main
from magi_sec.skill_install import (
    ALL_SKILLS, ASSESS_FILES, ASSESS_SKILL, SKILLS, DISCOVERY_FILES, DISCOVERY_SKILL,
    SETUP_FILES, SETUP_SKILL, SKILL_FILES, SKILL_NAME, SkillInstallError, install_skill,
)

ROOT = Path(__file__).resolve().parents[1]


class SkillInstallTests(unittest.TestCase):
    def test_install_both_exactly_and_idempotently(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            results = install_skill(ROOT, project, "both")
            self.assertEqual([state for _, state in results], ["installed", "installed"])
            for path, _ in results:
                for relative in SKILL_FILES:
                    self.assertEqual(
                        (path / relative).read_bytes(),
                        (ROOT / "skills" / SKILL_NAME / relative).read_bytes(),
                    )
            self.assertEqual([state for _, state in install_skill(ROOT, project, "both")],
                             ["unchanged", "unchanged"])

    def test_single_client_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            install_skill(ROOT, project, "claude")
            self.assertTrue((project / ".claude/skills" / SKILL_NAME / "SKILL.md").is_file())
            self.assertFalse((project / ".agents").exists())

    def test_conflict_preflights_both_and_preserves_existing(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            skill = project / ".claude/skills" / SKILL_NAME
            skill.mkdir(parents=True)
            file = skill / "SKILL.md"
            file.write_text("user's existing skill")
            with self.assertRaises(SkillInstallError):
                install_skill(ROOT, project, "both")
            self.assertEqual(file.read_text(), "user's existing skill")
            self.assertFalse((project / ".agents").exists())

    def test_rejects_symlinked_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            elsewhere = project / "other"
            elsewhere.mkdir()
            try:
                (project / ".agents").symlink_to(elsewhere, target_is_directory=True)
            except OSError:
                self.skipTest("symlink creation unavailable")
            with self.assertRaises(SkillInstallError):
                install_skill(ROOT, project, "codex")
            self.assertEqual(list(elsewhere.iterdir()), [])

    def test_missing_canonical_source_fails_before_destination_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            with self.assertRaises(SkillInstallError):
                install_skill(project, project, "both")
            self.assertFalse((project / ".agents").exists())

    def test_discovery_installs_separately_and_preserves_review_skill(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            review = install_skill(ROOT, project, "both")
            discovery = install_skill(ROOT, project, "both", DISCOVERY_SKILL)
            for path, state in discovery:
                self.assertEqual(state, "installed")
                self.assertEqual(path.name, DISCOVERY_SKILL)
                for relative in DISCOVERY_FILES:
                    self.assertEqual((path / relative).read_bytes(),
                                     (ROOT / "skills" / DISCOVERY_SKILL / relative).read_bytes())
            self.assertEqual([state for _, state in install_skill(ROOT, project, "both", DISCOVERY_SKILL)],
                             ["unchanged", "unchanged"])
            for path, _ in review:
                self.assertEqual((path / "SKILL.md").read_bytes(),
                                 (ROOT / "skills" / SKILL_NAME / "SKILL.md").read_bytes())

    def test_discovery_conflict_does_not_install_other_client(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            skill = project / ".claude/skills" / DISCOVERY_SKILL
            skill.mkdir(parents=True)
            file = skill / "SKILL.md"
            file.write_text("existing discovery skill")
            with self.assertRaises(SkillInstallError):
                install_skill(ROOT, project, "both", DISCOVERY_SKILL)
            self.assertEqual(file.read_text(), "existing discovery skill")
            self.assertFalse((project / ".agents").exists())

    def test_setup_skill_installs_both_exactly_without_running_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            results = install_skill(ROOT, project, "both", SETUP_SKILL)
            self.assertEqual([state for _, state in results], ["installed", "installed"])
            for path, _ in results:
                for relative in SETUP_FILES:
                    self.assertEqual((path / relative).read_bytes(),
                                     (ROOT / "skills" / SETUP_SKILL / relative).read_bytes())
            self.assertEqual([state for _, state in install_skill(ROOT, project, "both", SETUP_SKILL)],
                             ["unchanged", "unchanged"])

    def test_coordinator_installs_separately_and_exactly(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            results = install_skill(ROOT, project, "claude", ASSESS_SKILL)
            self.assertEqual(len(results), 1)
            path, state = results[0]
            self.assertEqual(state, "installed")
            self.assertEqual(path.name, ASSESS_SKILL)
            for relative in ASSESS_FILES:
                self.assertEqual((path / relative).read_bytes(), (ROOT / "skills" / ASSESS_SKILL / relative).read_bytes())
            self.assertFalse((project / ".agents").exists())

    def test_install_all_both_is_exact_and_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            results = install_skill(ROOT, project, "both", ALL_SKILLS)
            self.assertEqual(len(results), 2 * len(SKILLS))
            self.assertTrue(all(state == "installed" for _, state in results))
            for destination, _ in results:
                for relative in SKILLS[destination.name]:
                    self.assertEqual((destination / relative).read_bytes(),
                                     (ROOT / "skills" / destination.name / relative).read_bytes())
            self.assertTrue(all(state == "unchanged" for _, state in install_skill(ROOT, project, "both", ALL_SKILLS)))

    def test_install_all_preflights_last_conflict_before_any_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            skill = project / ".claude/skills" / ASSESS_SKILL
            skill.mkdir(parents=True)
            file = skill / "SKILL.md"
            file.write_text("existing coordinator")
            with self.assertRaises(SkillInstallError):
                install_skill(ROOT, project, "both", ALL_SKILLS)
            self.assertEqual(file.read_text(), "existing coordinator")
            self.assertFalse((project / ".agents").exists())
            self.assertEqual(list((project / ".claude/skills").iterdir()), [skill])

    def test_install_all_rolls_back_new_artifacts_but_preserves_existing(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            existing, = install_skill(ROOT, project, "codex", SKILL_NAME)
            original_open = Path.open

            def fail_on_coordinator(path, *args, **kwargs):
                if project in path.parents and ASSESS_SKILL in path.parts and args and args[0] == "xb":
                    raise OSError("synthetic write failure")
                return original_open(path, *args, **kwargs)

            with patch.object(Path, "open", fail_on_coordinator), self.assertRaises(OSError):
                install_skill(ROOT, project, "codex", ALL_SKILLS)
            self.assertEqual(list((project / ".agents/skills").iterdir()), [existing[0]])
            self.assertEqual((existing[0] / "SKILL.md").read_bytes(),
                             (ROOT / "skills" / SKILL_NAME / "SKILL.md").read_bytes())


    def test_bundled_all_matches_canonical_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            # The default must use installed resources, not a target-controlled
            # lookalike skills directory.
            decoy = project / "skills" / SKILL_NAME
            decoy.mkdir(parents=True)
            (decoy / "SKILL.md").write_text("untrusted target-local content")
            args = ["install-skill", "--project", str(project), "--client", "both", "--skill", "all"]
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(main(args), 0)
                self.assertEqual(main(args), 0)
            for client in (".agents", ".claude"):
                for name, files in SKILLS.items():
                    destination = project / client / "skills" / name
                    self.assertEqual({p.relative_to(destination) for p in destination.rglob("*") if p.is_file()},
                                     set(files))
                    for relative in files:
                        self.assertEqual((destination / relative).read_bytes(),
                                         (ROOT / "skills" / name / relative).read_bytes())

    def test_bundled_conflict_refuses_both_and_no_checkout_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            conflict = project / ".claude" / "skills" / ASSESS_SKILL
            conflict.mkdir(parents=True)
            (conflict / "SKILL.md").write_text("user skill")
            with self.assertRaises(SkillInstallError):
                install_skill(None, project, "both", ALL_SKILLS)
            self.assertFalse((project / ".agents").exists())
            self.assertEqual((conflict / "SKILL.md").read_text(), "user skill")
            # An explicit but invalid checkout must never silently fall back.
            with self.assertRaises(SkillInstallError):
                install_skill(project, project, "codex", ALL_SKILLS)
            self.assertFalse((project / ".agents").exists())

    def test_missing_bundled_resource_fails_before_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            root = project / "incomplete-package"
            root.mkdir()
            with patch("magi_sec.skill_install.package_files", return_value=root), \
                    self.assertRaises(SkillInstallError):
                install_skill(None, project, "both", ALL_SKILLS)
            self.assertFalse((project / ".agents").exists())
            self.assertFalse((project / ".claude").exists())

    def test_missing_resource_import_returns_clear_cli_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            with patch("magi_sec.skill_install.package_files", side_effect=ModuleNotFoundError), \
                    redirect_stdout(StringIO()), redirect_stderr(StringIO()) as err:
                status = main(["install-skill", "--project", str(project), "--client", "codex"])
            self.assertEqual(status, 2)
            self.assertIn("skill installation failed", err.getvalue())
            self.assertFalse((project / ".agents").exists())
