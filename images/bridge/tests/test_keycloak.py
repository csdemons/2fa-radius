"""Tests for the Keycloak HTTP client (twof.keycloak) using mocked urlopen.

Every assertion here is written against the real contract of
:class:`twof.keycloak.KeycloakClient`:

* ``get_admin_token(user, password, *, client_id=..., force=...)`` — the
  admin token is cached until shortly before it expires,
* ``find_user`` relies on Keycloak's server-side exact match and returns the
  first hit or ``None``,
* ``get_user_groups`` returns a list of group *names* (strings),
* ``get_totp_secret`` probes the credential JSON (``secretData`` JSON string,
  a direct ``value``/``secret`` string, or ``config.*``),
* ``validate_password`` classifies the password grant into OK / NEEDS_OTP /
  INVALID / ERROR,
* transport failures are surfaced as :class:`KeycloakError` (fail closed).
"""
import io
import json
import unittest
import urllib.error
import urllib.request
from unittest import mock

from twof.keycloak import (
    KeycloakClient, KeycloakError,
    PASSWORD_OK, PASSWORD_INVALID, PASSWORD_NEEDS_OTP, PASSWORD_ERROR,
)


class FakeResponse:
    """Minimal stand-in for http.client.HTTPResponse."""

    def __init__(self, status, body=b""):
        self.status = status
        self.code = status
        self._body = body if isinstance(body, bytes) else body.encode("utf-8")

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def http_error(status, body):
    raw = body if isinstance(body, bytes) else body.encode("utf-8")
    return urllib.error.HTTPError(
        "http://kc/token", status, "err", {}, io.BytesIO(raw))


class ClientTestBase(unittest.TestCase):
    def setUp(self):
        self.client = KeycloakClient("http://kc:8080", "2f", timeout=5)


class TestToken(ClientTestBase):
    def test_get_admin_token_success_and_cache(self):
        responses = [FakeResponse(200, json.dumps(
            {"access_token": "tok123", "expires_in": 300}))]
        calls = []

        def fake_urlopen(req, timeout=None):
            calls.append(req)
            return responses.pop(0)

        with mock.patch.object(urllib.request, "urlopen", side_effect=fake_urlopen):
            tok1 = self.client.get_admin_token("admin", "pw", client_id="admin-cli")
            tok2 = self.client.get_admin_token("admin", "pw", client_id="admin-cli")
        self.assertEqual(tok1, "tok123")
        self.assertEqual(tok2, "tok123")  # served from cache
        self.assertEqual(len(calls), 1)
        self.assertIn("/realms/2f/protocol/openid-connect/token", calls[0].full_url)

    def test_get_admin_token_failure(self):
        with mock.patch.object(
                urllib.request, "urlopen",
                side_effect=http_error(401, b'{"error":"invalid_grant"}')):
            with self.assertRaises(KeycloakError):
                self.client.get_admin_token("admin", "bad", client_id="admin-cli")

    def test_token_response_without_token(self):
        with mock.patch.object(urllib.request, "urlopen",
                               return_value=FakeResponse(200, b'{"foo":1}')):
            with self.assertRaises(KeycloakError):
                self.client.get_admin_token("admin", "pw", client_id="admin-cli")


class TestUserLookup(ClientTestBase):
    def test_find_user(self):
        users = [{"id": "u1", "username": "alice", "enabled": True}]
        with mock.patch.object(urllib.request, "urlopen",
                               return_value=FakeResponse(200, json.dumps(users))):
            alice = self.client.find_user("alice", "tok")
        self.assertIsNotNone(alice)
        self.assertEqual(alice["id"], "u1")

    def test_find_user_not_found(self):
        # Keycloak does the exact-match filtering server-side; an empty hit
        # list means the user was not found.
        with mock.patch.object(urllib.request, "urlopen",
                               return_value=FakeResponse(200, b"[]")):
            self.assertIsNone(self.client.find_user("carol", "tok"))

    def test_find_user_uppercase_query(self):
        users = [{"id": "u1", "username": "alice", "enabled": True}]
        with mock.patch.object(urllib.request, "urlopen",
                               return_value=FakeResponse(200, json.dumps(users))):
            self.assertIsNotNone(self.client.find_user("ALICE", "tok"))

    def test_get_user_groups(self):
        groups = [{"id": "g1", "name": "linux-prod", "path": "/linux-prod"}]
        with mock.patch.object(urllib.request, "urlopen",
                               return_value=FakeResponse(200, json.dumps(groups))):
            result = self.client.get_user_groups("u1", "tok")
        # get_user_groups returns group *names* (list of str), not dicts.
        self.assertEqual(result, ["linux-prod"])

    def test_get_credentials_and_totp_secret(self):
        # Realistic Keycloak layout: secretData is a JSON-encoded string.
        creds = [{"id": "c1", "type": "totp",
                  "secretData": json.dumps({"secret": "JBSWY3DPEHPK3PXP"})}]
        with mock.patch.object(urllib.request, "urlopen",
                               return_value=FakeResponse(200, json.dumps(creds))):
            self.assertEqual(len(self.client.get_credentials("u1", "tok")), 1)
            self.assertEqual(self.client.get_totp_secret("u1", "tok"),
                             "JBSWY3DPEHPK3PXP")

    def test_totp_secret_direct_value(self):
        # Some Keycloak versions expose the secret as a plain string value.
        creds = [{"id": "c1", "type": "otp", "value": "JBSWY3DPEHPK3PXP"}]
        with mock.patch.object(urllib.request, "urlopen",
                               return_value=FakeResponse(200, json.dumps(creds))):
            self.assertEqual(self.client.get_totp_secret("u1", "tok"),
                             "JBSWY3DPEHPK3PXP")

    def test_get_totp_secret_absent(self):
        creds = [{"id": "c1", "type": "password"}]
        with mock.patch.object(urllib.request, "urlopen",
                               return_value=FakeResponse(200, json.dumps(creds))):
            self.assertIsNone(self.client.get_totp_secret("u1", "tok"))


class TestValidatePassword(ClientTestBase):
    def _validate(self, side_effect):
        if isinstance(side_effect, FakeResponse):
            patcher = mock.patch.object(urllib.request, "urlopen",
                                        return_value=side_effect)
        else:
            patcher = mock.patch.object(urllib.request, "urlopen",
                                        side_effect=side_effect)
        with patcher:
            return self.client.validate_password(
                "alice", "pw123456", client_id="2f-bridge", client_secret="s3cret")

    def test_password_ok(self):
        self.assertEqual(self._validate(FakeResponse(200, b'{"access_token":"x"}')),
                         PASSWORD_OK)

    def test_invalid_credentials_hint(self):
        body = b'{"error":"invalid_grant","error_description":"Invalid user credentials"}'
        self.assertEqual(self._validate(http_error(400, body)), PASSWORD_INVALID)

    def test_invalid_grant_error_code(self):
        # When error_description is absent, the "error" field is used.
        body = b'{"error":"invalid_grant"}'
        self.assertEqual(self._validate(http_error(400, body)), PASSWORD_INVALID)

    def test_otp_hint_means_password_ok(self):
        body = b'{"error":"invalid_grant","error_description":"otp not correct"}'
        self.assertEqual(self._validate(http_error(400, body)), PASSWORD_NEEDS_OTP)

    def test_400_without_hints_is_error(self):
        self.assertEqual(self._validate(http_error(400, b'{"error":"invalid_request"}')),
                         PASSWORD_ERROR)

    def test_500_is_error(self):
        self.assertEqual(self._validate(http_error(500, b"boom")), PASSWORD_ERROR)

    def test_network_error_raises(self):
        # Transport failures are surfaced as KeycloakError so the orchestrator
        # can fail closed; validate_password does not swallow them.
        with self.assertRaises(KeycloakError):
            self._validate(urllib.error.URLError("refused"))

    def test_request_shape(self):
        captured = {}

        def fake_urlopen(req, timeout=None):
            captured["url"] = req.full_url
            captured["data"] = req.data
            captured["timeout"] = timeout
            return FakeResponse(200, b'{"access_token":"x"}')

        with mock.patch.object(urllib.request, "urlopen", side_effect=fake_urlopen):
            self.client.validate_password("alice", "pw123456",
                                          client_id="2f-bridge",
                                          client_secret="s3cret")
        self.assertIn("/realms/2f/protocol/openid-connect/token", captured["url"])
        self.assertEqual(captured["timeout"], 5)
        fields = dict(pair.split("=", 1) for pair in
                      captured["data"].decode("utf-8").split("&"))
        self.assertEqual(fields["grant_type"], "password")
        self.assertEqual(fields["client_id"], "2f-bridge")
        self.assertEqual(fields["username"], "alice")
        self.assertEqual(fields["password"], "pw123456")


if __name__ == "__main__":
    unittest.main()
