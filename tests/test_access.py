import json
import tempfile
import unittest
from pathlib import Path

from demo import run_demo
from src.audit_logger import AccessLevel, AuditLogger, User
from src.pii_redactor import PIIRedactor


class AccessTests(unittest.TestCase):
    def setUp(self):
        self.logger = AuditLogger()
        self.token = "[EMAIL_1]"
        self.value = "demo@example.invalid"
        self.logger.register_pii(self.token, self.value, "email")
        self.guest = User("guest", "Test", AccessLevel.PUBLIC)
        self.staff = User("staff", "Test", AccessLevel.INTERNAL)

    def test_public_denied_without_original_or_fingerprint(self):
        value, entry = self.logger.demask(self.token, self.guest, reason="Rollentest")
        self.assertIsNone(value)
        self.assertFalse(entry.success)
        self.assertEqual(entry.action, "DEMASK_DENIED")
        self.assertEqual(entry.original_hash, "")
        self.assertEqual(self.logger.entries, [entry])
        self.assertNotIn(self.value, self.logger.export_json())

    def test_unknown_token_and_missing_reason_are_recorded(self):
        for token, reason in [
            (self.token, ""),
            (self.token, " \t\n"),
            ("[EMAIL_2]", "Test"),
        ]:
            with self.subTest(token=token, reason=reason):
                value, entry = self.logger.demask(token, self.staff, reason)
                self.assertIsNone(value)
                self.assertFalse(entry.success)
                self.assertEqual(entry.action, "DEMASK_ATTEMPT")
        self.assertEqual(self.logger.get_summary()["denied_accesses"], 3)

    def test_new_document_cannot_overwrite_token(self):
        for value, kind in [("other@example.invalid", "email"), (self.value, "phone")]:
            with self.assertRaises(ValueError):
                self.logger.register_pii(self.token, value, kind)
        original, entry = self.logger.demask(self.token, self.staff, "Test")
        self.assertEqual(original, self.value)
        self.assertTrue(entry.success)

    def test_batch_does_not_expand_tokens_inside_originals(self):
        self.logger.register_pii("[NAME_1]", "[NAME_2]", "name")
        self.logger.register_pii("[NAME_2]", "Testperson", "name")
        text, entries = self.logger.batch_demask(
            "[NAME_1] [NAME_1]", self.staff, "Test"
        )
        self.assertEqual(text, "[NAME_2] [NAME_2]")
        self.assertEqual(len(entries), 1)

    def test_file_log_and_summary_match_the_access_decisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "audit.jsonl"
            logger = AuditLogger(log_file=str(log))
            logger.register_pii(self.token, self.value, "email")
            for user in (self.guest, self.staff):
                logger.demask(self.token, user, "Test")
            export = json.loads(logger.export_json())
            raw = log.read_text(encoding="utf-8")
            self.assertNotIn(self.value, raw)
            self.assertEqual(
                [json.loads(line) for line in raw.splitlines()], export["entries"]
            )
            self.assertEqual(export["summary"]["successful_accesses"], 1)
            self.assertEqual(export["summary"]["denied_accesses"], 1)

    def test_account_and_card_remain_restricted_after_masking(self):
        for value in ("DE00 0000 0000 0000 0000 00", "0000 0000 0000 0000"):
            result = PIIRedactor().redact(value)
            (match,) = result.matches
            self.logger.register_pii(
                match.placeholder, match.text, match.pii_type.value
            )
            for level in AccessLevel:
                with self.subTest(kind=match.pii_type, level=level):
                    user = User("test", "Testkonto", level)
                    original, entry = self.logger.demask(
                        match.placeholder, user, "Test"
                    )
                    allowed = level in (AccessLevel.RESTRICTED, AccessLevel.ADMIN)
                    self.assertEqual(entry.success, allowed)
                    self.assertEqual(original, value if allowed else None)

    def test_demo_shows_only_authorized_fields(self):
        demo = run_demo()
        self.assertEqual(demo["masked"], "Kontakt [EMAIL_1], IP [IP_ADDRESS_1]")
        public = demo["views"]["PUBLIC"]
        self.assertEqual(public["text"], demo["masked"])
        self.assertEqual(public["actions"], ["DEMASK_DENIED", "DEMASK_DENIED"])
        staff = demo["views"]["INTERNAL"]
        self.assertEqual(
            staff["text"], "Kontakt demo@example.invalid, IP [IP_ADDRESS_1]"
        )
        self.assertEqual(staff["actions"], ["DEMASK_SUCCESS", "DEMASK_DENIED"])
