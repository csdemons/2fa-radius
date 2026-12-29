"""Tests for the audit logger (twof.audit)."""
import json
import os
import tempfile
import unittest

from twof.audit import AuditLogger


class TestAuditLogger(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".log")
        os.close(fd)
        self.logger = AuditLogger(self.path)

    def tearDown(self):
        self.logger.close()
        os.unlink(self.path)

    def _lines(self):
        with open(self.path, "r", encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def test_auth_event_written_as_json_line(self):
        self.logger.auth("alice", "10.1.1.1", "10.0.0.5", accepted=True,
                         reason="", groups=["linux-prod"], totp_ok=True,
                         password_ok="ok")
        self.logger.auth("bob", "10.1.1.2", None, accepted=False,
                         reason="invalid_password")
        lines = self._lines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["event"], "auth")
        self.assertEqual(lines[0]["username"], "alice")
        self.assertEqual(lines[0]["accepted"], True)
        self.assertEqual(lines[0]["groups"], ["linux-prod"])
        self.assertEqual(lines[1]["accepted"], False)
        self.assertEqual(lines[1]["reason"], "invalid_password")
        self.assertIn("ts", lines[0])

    def test_auth_signature_has_no_credential_fields(self):
        # The auth() API must not even accept password/TOTP material, so a
        # credential can never end up in the log by accident.
        import inspect
        params = inspect.signature(AuditLogger.auth).parameters
        for banned in ("password", "totp", "otp", "secret", "code"):
            self.assertNotIn(banned, params)

    def test_event_records_structured_fields(self):
        self.logger.event("custom", user="alice", nested={"a": 1})
        lines = self._lines()
        self.assertEqual(lines[0]["event"], "custom")
        self.assertEqual(lines[0]["user"], "alice")
        self.assertEqual(lines[0]["nested"], {"a": 1})

    def test_error_event(self):
        self.logger.error("inventory_broken", path="/x.json", error="boom")
        lines = self._lines()
        # error(type, **fields) records the given event type verbatim.
        self.assertEqual(lines[0]["event"], "inventory_broken")
        self.assertEqual(lines[0]["error"], "boom")

    def test_close_is_idempotent(self):
        self.logger.close()
        self.logger.close()

    def test_empty_path_logs_without_file(self):
        logger = AuditLogger("")
        logger.event("test", a=1)  # must not raise
        logger.close()


if __name__ == "__main__":
    unittest.main()
