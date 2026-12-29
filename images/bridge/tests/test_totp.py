"""TOTP/HOTP tests, including the RFC 6238 Appendix B test vectors."""
import base64
import unittest

from twof import totp as totp_mod
from twof.totp import (
    TotpConfig, TotpError, hotp, totp, verify, _normalize_secret,
)

# RFC 6238 Appendix B: SHA1 secret is the ASCII string "12345678901234567890".
RFC_SECRET_B32 = base64.b32encode(b"12345678901234567890").decode("ascii")

# (unix_time, 8-digit TOTP for SHA1)
RFC_VECTORS_SHA1 = [
    (59, "94287082"),
    (1111111109, "07081804"),
    (1111111111, "14050471"),
    (1234567890, "89005924"),
    (2000000000, "69279037"),
]


class TestNormalizeSecret(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(_normalize_secret(RFC_SECRET_B32), b"12345678901234567890")

    def test_tolerates_spaces_and_case(self):
        spaced = " ".join(RFC_SECRET_B32[i:i + 4] for i in range(0, len(RFC_SECRET_B32), 4))
        self.assertEqual(_normalize_secret(spaced.lower()), b"12345678901234567890")

    def test_empty_raises(self):
        with self.assertRaises(TotpError):
            _normalize_secret("")

    def test_invalid_raises(self):
        with self.assertRaises(TotpError):
            _normalize_secret("0123456!")  # '!' is not base32


class TestHotpRfc4226(unittest.TestCase):
    def test_rfc4226_appendix_d(self):
        # RFC 4226 Appendix D: secret "12345678901234567890", 8 digits.
        secret = b"12345678901234567890"
        expected = ["755224", "287082", "359152", "969429", "338314",
                    "254676", "287922", "162583", "399871", "520489"]
        for counter, exp in enumerate(expected):
            self.assertEqual(hotp(secret, counter, digits=6), exp)


class TestTotpRfc6238(unittest.TestCase):
    def test_sha1_vectors(self):
        for t, expected in RFC_VECTORS_SHA1:
            with self.subTest(t=t):
                self.assertEqual(totp(RFC_SECRET_B32, t=t, digits=8, algo="sha1"), expected)

    def test_sha256_vector(self):
        secret = base64.b32encode(b"12345678901234567890123456789012").decode()
        self.assertEqual(totp(secret, t=59, digits=8, algo="sha256"), "46119246")

    def test_sha512_vector(self):
        secret = base64.b32encode(b"1234567890123456789012345678901234567890123456789012345678901234").decode()
        self.assertEqual(totp(secret, t=59, digits=8, algo="sha512"), "90693936")

    def test_unsupported_algo(self):
        with self.assertRaises(TotpError):
            totp(RFC_SECRET_B32, t=59, digits=8, algo="rot13")


class TestVerify(unittest.TestCase):
    def setUp(self):
        self.secret = TotpConfig().generate_secret(20)
        self.now = 1_700_000_000

    def test_current_code_accepts(self):
        code = totp(self.secret, t=self.now, digits=6)
        self.assertTrue(verify(self.secret, code, window=0, t=self.now))

    def test_wrong_window_rejects(self):
        code = totp(self.secret, t=self.now, digits=6)
        # Ask for a step away with zero window -> reject.
        self.assertFalse(verify(self.secret, code, window=0, t=self.now + 30))

    def test_window_absorbs_drift(self):
        code = totp(self.secret, t=self.now, digits=6)
        # One step in the future, window=1 -> accept.
        self.assertTrue(verify(self.secret, code, window=1, t=self.now + 30))

    def test_bad_code_format(self):
        self.assertFalse(verify(self.secret, "12345", window=1, t=self.now))
        self.assertFalse(verify(self.secret, "", window=1, t=self.now))
        self.assertFalse(verify(self.secret, "abcdef", window=1, t=self.now))
        self.assertFalse(verify(self.secret, None, window=1, t=self.now))

    def test_config_verify_roundtrip(self):
        cfg = TotpConfig(digits=6, step=30, algo="sha1", window=1)
        code = totp(self.secret, t=self.now, digits=6)
        self.assertTrue(cfg.verify(self.secret, code, t=self.now))


if __name__ == "__main__":
    unittest.main()
