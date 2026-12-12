"""Unit tests for the unified Sanitizer facade."""

import unittest

from indo_sanitizer import RedactionMode, Sanitizer


class TestSanitizer(unittest.TestCase):
    def test_full_pipeline_and_restore(self) -> None:
        sanitizer = Sanitizer()
        raw = (
            "Mhn bantuannya min, sy blm dpt verifikasi. "
            "NIK sy 3273011508990001 & no 081234567890"
        )
        res = sanitizer.sanitize(raw, mode=RedactionMode.PLACEHOLDER)

        self.assertTrue(res.redacted)
        self.assertTrue(res.normalized)
        self.assertIsNone(res.original_text)
        self.assertEqual(
            res.text,
            "Mohon bantuannya min, saya belum dapat verifikasi. "
            "NIK saya <NIK_1> & no <PHONE_1>",
        )
        self.assertNotIn("3273011508990001", repr(res))

        llm_reply = "Data <NIK_1> dan <PHONE_1> sudah diverifikasi."
        restored = sanitizer.restore(llm_reply, res.mapping)
        self.assertEqual(
            restored,
            "Data 3273011508990001 dan 081234567890 sudah diverifikasi.",
        )

    def test_selective_disable_flags_and_include_original(self) -> None:
        sanitizer = Sanitizer()
        raw = "yg punya NIK 3273011508990001"
        only_norm = sanitizer.sanitize(raw, redact=False, normalize=True, include_original=True)
        self.assertEqual(only_norm.text, "yang punya NIK 3273011508990001")
        self.assertEqual(only_norm.original_text, raw)

        only_redact = sanitizer.sanitize(raw, redact=True, normalize=False)
        self.assertEqual(only_redact.text, "yg punya NIK <NIK_1>")


if __name__ == "__main__":
    unittest.main()
