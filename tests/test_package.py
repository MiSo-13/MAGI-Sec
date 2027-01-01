"""Verify installed package metadata and required fixture resources."""

from contextlib import redirect_stdout
from importlib import resources
from importlib.metadata import version
from io import StringIO
from pathlib import Path
import unittest

from magi_sec.cli import main

import magi_sec


class PackageSmokeTest(unittest.TestCase):
    def test_package_can_be_imported(self) -> None:
        self.assertIsNotNone(magi_sec.__doc__)

    def test_installed_version_matches_distribution(self):
        with redirect_stdout(StringIO()) as output, self.assertRaises(SystemExit) as exc:
            main(["--version"])
        self.assertEqual(exc.exception.code, 0)
        self.assertEqual(output.getvalue().strip(), f"magi-sec {version('magi-sec')}")

    def test_spring_fixture_files_are_packaged(self):
        root = resources.files("magi_sec.adapters").joinpath("spring_lab")
        for name in ("SpringFixtureWorker.java", "dependencies.json", "pom.xml"):
            with self.subTest(resource=name):
                self.assertTrue(root.joinpath(name).is_file())
                self.assertTrue(root.joinpath(name).read_bytes())

    def test_every_implementation_module_is_installed(self):
        # Package mapping is explicit, so catch accidental omission of future
        # implementation subpackages without building another wheel in CI.
        source = Path(__file__).resolve().parents[1] / "src" / "magi_sec"
        installed = resources.files("magi_sec")
        for path in source.rglob("*.py"):
            relative = path.relative_to(source)
            with self.subTest(module=str(relative)):
                self.assertTrue(installed.joinpath(*relative.parts).is_file())


if __name__ == "__main__":
    unittest.main()
