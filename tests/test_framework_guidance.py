"""Trust and versioning boundaries of the fixed framework checklist."""

import unittest
from unittest.mock import patch

from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.framework_guidance import (
    FRAMEWORKS, FrameworkGuidance, framework_guidance, load_guidance_reference, require_guidance_approval,
)
from magi_sec.domain.models import ParticipantRole


class FrameworkGuidanceTests(unittest.TestCase):
    def test_fixed_guides_have_distinct_role_views_and_stable_reference(self):
        digests = set()
        for name in FRAMEWORKS:
            guide = framework_guidance(name)
            ref = guide.summary()
            self.assertEqual(guide, load_guidance_reference(ref))
            self.assertEqual(ref, framework_guidance(name).summary())
            self.assertEqual(len(ref["guidance_sha256"]), 64)
            self.assertEqual(len({guide.text(role) for role in ParticipantRole} | {guide.text()}), 4)
            digests.add(ref["guidance_sha256"])
        self.assertEqual(len(digests), len(FRAMEWORKS))
        self.assertIsNone(framework_guidance(None))

    def test_content_change_invalidates_approval_and_reference(self):
        guide = FrameworkGuidance("django")
        original = guide.summary()
        require_guidance_approval(guide, original["guidance_sha256"])
        with patch.dict("magi_sec.application.framework_guidance._CHECKLISTS", {"django": "Updated guidance"}):
            self.assertNotEqual(guide.summary(), original)
            with self.assertRaises(DetectorInputError):
                load_guidance_reference(original)
            with self.assertRaises(DetectorInputError):
                require_guidance_approval(guide, original["guidance_sha256"])

    def test_no_untrusted_framework_or_free_form_guidance(self):
        for name in ("auto", "spring; command", "", None, {}, True):
            with self.subTest(name=name), self.assertRaises(DetectorInputError):
                FrameworkGuidance(name)
        with self.assertRaises(DetectorInputError):
            load_guidance_reference({"framework": "django", "version": "other", "guidance_sha256": "0" * 64})
        with self.assertRaises(DetectorInputError):
            require_guidance_approval(None, "0" * 64)
        with self.assertRaises(DetectorInputError):
            require_guidance_approval(FrameworkGuidance("spring"), "0" * 64, dry_run=True)
