"""Smoke test for the initial installable package."""

import unittest

import magi_sec


class PackageSmokeTest(unittest.TestCase):
    def test_package_can_be_imported(self) -> None:
        self.assertIsNotNone(magi_sec.__doc__)


if __name__ == "__main__":
    unittest.main()
