"""Project-local skill installation cannot overwrite user skills."""

from pathlib import Path
import tempfile
import unittest

from magi_sec.skill_install import SKILL_FILES, SKILL_NAME, SkillInstallError, install_skill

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
