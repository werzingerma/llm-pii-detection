import json
import unittest

from src.pii_redactor import PIIRedactor, PIIType


class RedactionTests(unittest.TestCase):
    def setUp(self):
        self.redactor = PIIRedactor()

    def test_complete_match_including_separators(self):
        for value, expected in [
            ("DE00 0000 0000 0000 0000 00", "IBAN"),
            ("DE00000000000000000000", "IBAN"),
            ("0000 0000 0000 0000", "CREDIT_CARD"),
            ("00 000000 X 000", "SSN"),
            ("+49 000 0000000", "PHONE"),
            ("000/00000-000", "PHONE"),
            ("01.01.2000", "DATE_OF_BIRTH"),
            ("192.0.2.7", "IP_ADDRESS"),
            ("demo+test@example.invalid", "EMAIL"),
        ]:
            with self.subTest(value=value):
                result = self.redactor.redact(f"Wert: {value}.")
                self.assertEqual(result.redacted_text, f"Wert: [{expected}_1].")
                self.assertEqual(result.matches[0].text, value)

    def test_placeholder_order_offsets_and_existing_tokens(self):
        text = "Für [EMAIL_1] → a@example.invalid und b@example.invalid"
        result = self.redactor.redact(text)
        self.assertEqual(
            result.redacted_text, "Für [EMAIL_1] → [EMAIL_2] und [EMAIL_3]"
        )
        for match in result.matches:
            self.assertEqual(text[match.start : match.end], match.text)
        self.assertNotIn("[EMAIL_1]", result.mapping)

    def test_ambiguous_format_is_rejected(self):
        with self.assertRaises(ValueError):
            PIIRedactor(placeholder_format="[X]").redact(
                "a@example.invalid b@example.invalid"
            )

    def test_default_export_omits_originals_and_mapping(self):
        text = "Kontakt demo@example.invalid"
        for hashed in (True, False):
            with self.subTest(hashed=hashed):
                result = PIIRedactor(hash_originals=hashed).redact(text)
                data = json.loads(result.to_json())
                self.assertEqual(data, result.to_dict())
                self.assertEqual(data["redacted_text"], "Kontakt [EMAIL_1]")
                self.assertNotIn("original_text", data)
                self.assertNotIn("mapping", data)
                self.assertNotIn("text", data["matches"][0])
                self.assertNotIn("original_hash", data["matches"][0])
                self.assertNotIn(
                    "demo@example.invalid", result.to_json() + repr(result)
                )
                full = json.loads(result.to_json(include_sensitive=True))
                self.assertEqual(full["original_text"], text)
                self.assertEqual(full["matches"][0]["text"], "demo@example.invalid")
                self.assertEqual(full["mapping"], result.mapping)

    def test_crossing_spans_are_fully_masked(self):
        redactor = PIIRedactor(
            custom_patterns={
                PIIType.NAME: {"pattern": "ABC", "confidence": 0.9},
                PIIType.ADDRESS: {"pattern": "BCD", "confidence": 0.8},
            }
        )
        result = redactor.redact("ABCD")
        self.assertEqual(result.redacted_text, "[CUSTOM_1]")
        self.assertEqual(result.matches[0].text, "ABCD")

    def test_explicit_types_and_unmatched_text(self):
        result = self.redactor.redact(
            "demo@example.invalid 192.0.2.7", pii_types=[PIIType.EMAIL]
        )
        self.assertEqual(result.redacted_text, "[EMAIL_1] 192.0.2.7")
        self.assertEqual(self.redactor.redact("Guten Tag!").matches, [])

    def test_invalid_or_unavailable_method_is_not_silently_accepted(self):
        for method in ("typo", "ner"):
            with self.assertRaises(ValueError):
                self.redactor.redact("demo@example.invalid", method=method)
