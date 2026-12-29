"""Tests for the authentication decision flow (twof.auth) with fakes.

The orchestrator calls the module-level ``totp_verify`` for code checking and
reads the TOTP secret from the secret provider, so we patch ``totp_verify``
to control pass/fail deterministically and inject fake Keycloak / secret /
inventory / audit collaborators.
"""
import unittest
from unittest import mock

from twof import auth as auth_mod
from twof.auth import Authenticator, split_credentials
from twof.config import BridgeConfig, KeycloakConfig
from twof.models import AuthRequest
from twof.keycloak import (
    KeycloakError,
    PASSWORD_OK, PASSWORD_INVALID, PASSWORD_NEEDS_OTP, PASSWORD_ERROR,
)


class FakeKeycloak:
    def __init__(self, users=None, password_result=PASSWORD_OK, groups=None,
                 raise_on=None):
        self.users = users or {}
        self.password_result = password_result
        self.groups = groups if groups is not None else []
        self.raise_on = raise_on

    def _maybe_raise(self, name):
        if self.raise_on == name:
            raise KeycloakError("simulated failure in " + name)

    def get_admin_token(self, user, password, client_id="admin-cli"):
        self._maybe_raise("token")
        return "tok"

    def find_user(self, username, token):
        self._maybe_raise("find_user")
        return self.users.get((username or "").lower())

    def validate_password(self, username, password, client_id=None, client_secret=None):
        self._maybe_raise("validate")
        return self.password_result

    def get_user_groups(self, user_id, token):
        self._maybe_raise("groups")
        return self.groups

    def get_totp_secret(self, user_id, token):
        return None


class FakeSecrets:
    def __init__(self, mapping):
        self.mapping = mapping

    def get_secret(self, username):
        return self.mapping.get((username or "").lower())


class FakeInventory:
    def __init__(self, allowed=True):
        self.allowed = allowed

    def is_allowed(self, groups, target):
        return self.allowed


class AuditSink:
    def __init__(self):
        self.events = []

    def auth(self, *a, **kw):
        self.events.append(("auth", a, kw))

    def error(self, *a, **kw):
        self.events.append(("error", a, kw))

    def event(self, *a, **kw):
        self.events.append(("event", a, kw))

    def close(self):
        pass


def make_config(**overrides):
    defaults = dict(
        secret_provider="keycloak",
        require_group_match=True,
        deny_when_target_unknown=False,
        totp_digits=6,
        totp_required=True,
        keycloak=KeycloakConfig(
            url="http://kc:8080", realm="2f", admin_user="admin",
            admin_password="adminpw", client_id="2f-bridge",
            client_secret="cs", admin_client_id="admin-cli"),
    )
    defaults.update(overrides)
    return BridgeConfig(**defaults)


def build(kc, secrets, inventory=None, config=None):
    audit = AuditSink()
    auth = Authenticator(
        config or make_config(), kc, secrets,
        inventory if inventory is not None else FakeInventory(allowed=True),
        audit, None)  # totp=None -> real TotpConfig(digits=6); verify is patched
    return auth, audit


ALICE = {"id": "u1", "username": "alice", "enabled": True}
SECRET = "JBSWY3DPEHPK3PXP"


class TestSplitCredentials(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(split_credentials(""), ("", None))
        self.assertEqual(split_credentials(None), ("", None))

    def test_no_digits_no_split(self):
        self.assertEqual(split_credentials("hunter2"), ("hunter2", None))
        self.assertEqual(split_credentials("abc"), ("abc", None))
        self.assertEqual(split_credentials("password"), ("password", None))

    def test_split_trailing_otp(self):
        self.assertEqual(split_credentials("hunter2123456"), ("hunter2", "123456"))
        self.assertEqual(split_credentials("Passw0rd123456"), ("Passw0rd", "123456"))

    def test_six_digits_only_no_split(self):
        # A bare 6-digit string leaves an empty password -> treated as password.
        self.assertEqual(split_credentials("123456"), ("123456", None))

    def test_cyrillic_password_with_otp(self):
        # The RDP single-field UX: "<пароль><6 цифр TOTP>" typed together.
        self.assertEqual(split_credentials("пароль123456"), ("пароль", "123456"))
        # Password that itself ends in digits still splits off the last 6.
        self.assertEqual(split_credentials("пароль123456789"), ("пароль123", "456789"))

    def test_custom_digits(self):
        self.assertEqual(split_credentials("pw12345678", digits=8), ("pw", "12345678"))


class TestHappyPath(unittest.TestCase):
    def test_accept_with_password_and_totp(self):
        kc = FakeKeycloak(users={"alice": ALICE}, password_result=PASSWORD_OK,
                          groups=["linux-prod"])
        secrets = FakeSecrets({"alice": SECRET})
        auth, audit = build(kc, secrets, FakeInventory(allowed=True))

        req = AuthRequest(username="alice", password="pw123456",
                          calling_station="10.1.1.1", called_station="10.0.0.5")
        with mock.patch.object(auth_mod, "totp_verify", return_value=True) as m:
            result = auth.authenticate(req)

        self.assertTrue(result.accepted)
        self.assertEqual(result.reason, "ok")
        self.assertEqual(result.groups, ["linux-prod"])
        self.assertEqual(result.reply_attributes.get("2f-User"), "alice")
        self.assertIn("linux-prod", result.reply_attributes.get("2f-Groups", ""))
        # The stored secret (not the typed password) is verified with the OTP
        # that was split off the combined credential.
        self.assertEqual(m.call_args[0][0], SECRET)
        self.assertEqual(m.call_args[0][1], "123456")
        self.assertTrue(any(e[0] == "auth" for e in audit.events))

    def test_password_needs_otp_still_accepted_with_code(self):
        kc = FakeKeycloak(users={"alice": ALICE},
                          password_result=PASSWORD_NEEDS_OTP, groups=["linux-prod"])
        auth, _ = build(kc, FakeSecrets({"alice": SECRET}))
        with mock.patch.object(auth_mod, "totp_verify", return_value=True):
            result = auth.authenticate(AuthRequest(username="alice",
                                                   password="pw123456",
                                                   called_station="10.0.0.5"))
        self.assertTrue(result.accepted)


class TestRejections(unittest.TestCase):
    def test_user_not_found(self):
        auth, _ = build(FakeKeycloak(users={}), FakeSecrets({}))
        result = auth.authenticate(AuthRequest(username="ghost", password="pw123456"))
        self.assertFalse(result.accepted)
        self.assertEqual(result.reason, "user_not_found")

    def test_user_disabled(self):
        kc = FakeKeycloak(users={"alice": {"id": "u1", "username": "alice",
                                           "enabled": False}})
        auth, _ = build(kc, FakeSecrets({"alice": SECRET}))
        result = auth.authenticate(AuthRequest(username="alice", password="pw123456"))
        self.assertFalse(result.accepted)
        self.assertEqual(result.reason, "user_disabled")

    def test_invalid_password(self):
        kc = FakeKeycloak(users={"alice": ALICE}, password_result=PASSWORD_INVALID)
        auth, _ = build(kc, FakeSecrets({"alice": SECRET}))
        result = auth.authenticate(AuthRequest(username="alice", password="pw123456"))
        self.assertFalse(result.accepted)
        self.assertEqual(result.reason, "invalid_password")

    def test_invalid_totp(self):
        kc = FakeKeycloak(users={"alice": ALICE}, password_result=PASSWORD_OK)
        auth, _ = build(kc, FakeSecrets({"alice": SECRET}))
        with mock.patch.object(auth_mod, "totp_verify", return_value=False):
            result = auth.authenticate(AuthRequest(username="alice", password="pw123456"))
        self.assertFalse(result.accepted)
        self.assertEqual(result.reason, "invalid_totp")

    def test_totp_required_but_missing(self):
        kc = FakeKeycloak(users={"alice": ALICE}, password_result=PASSWORD_OK)
        auth, _ = build(kc, FakeSecrets({"alice": SECRET}))
        # Password with no trailing OTP.
        result = auth.authenticate(AuthRequest(username="alice", password="pwonly"))
        self.assertFalse(result.accepted)
        self.assertEqual(result.reason, "totp_required")

    def test_totp_not_enrolled(self):
        kc = FakeKeycloak(users={"alice": ALICE}, password_result=PASSWORD_OK)
        auth, _ = build(kc, FakeSecrets({}))  # no secret stored for alice
        result = auth.authenticate(AuthRequest(username="alice", password="pw123456"))
        self.assertFalse(result.accepted)
        self.assertEqual(result.reason, "totp_not_enrolled")

    def test_totp_optional_when_not_required_and_no_secret(self):
        kc = FakeKeycloak(users={"alice": ALICE}, password_result=PASSWORD_OK,
                          groups=["linux-prod"])
        config = make_config(totp_required=False)
        auth, _ = build(kc, FakeSecrets({}), FakeInventory(allowed=True), config)
        result = auth.authenticate(AuthRequest(username="alice", password="pwonly",
                                               called_station="10.0.0.5"))
        self.assertTrue(result.accepted)

    def test_target_denied(self):
        kc = FakeKeycloak(users={"alice": ALICE}, password_result=PASSWORD_OK,
                          groups=["linux-prod"])
        auth, _ = build(kc, FakeSecrets({"alice": SECRET}), FakeInventory(allowed=False))
        with mock.patch.object(auth_mod, "totp_verify", return_value=True):
            result = auth.authenticate(AuthRequest(username="alice", password="pw123456",
                                                   called_station="10.0.0.5"))
        self.assertFalse(result.accepted)
        self.assertEqual(result.reason, "target_denied")

    def test_target_unknown_denied(self):
        kc = FakeKeycloak(users={"alice": ALICE}, password_result=PASSWORD_OK,
                          groups=["linux-prod"])
        config = make_config(deny_when_target_unknown=True)
        auth, _ = build(kc, FakeSecrets({"alice": SECRET}),
                         FakeInventory(allowed=True), config)
        with mock.patch.object(auth_mod, "totp_verify", return_value=True):
            # No called_station/nas_ip -> target is None.
            result = auth.authenticate(AuthRequest(username="alice", password="pw123456"))
        self.assertFalse(result.accepted)
        self.assertEqual(result.reason, "target_unknown")

    def test_no_username(self):
        auth, _ = build(FakeKeycloak(), FakeSecrets({}))
        result = auth.authenticate(AuthRequest(username="", password="pw123456"))
        self.assertFalse(result.accepted)
        self.assertEqual(result.reason, "no_username")

    def test_group_match_skipped_when_disabled(self):
        kc = FakeKeycloak(users={"alice": ALICE}, password_result=PASSWORD_OK,
                          groups=["linux-prod"])
        config = make_config(require_group_match=False)
        auth, _ = build(kc, FakeSecrets({"alice": SECRET}),
                        FakeInventory(allowed=False), config)
        with mock.patch.object(auth_mod, "totp_verify", return_value=True):
            result = auth.authenticate(AuthRequest(username="alice", password="pw123456",
                                                   called_station="10.0.0.5"))
        self.assertTrue(result.accepted)


class TestFailClosed(unittest.TestCase):
    def _run(self, raise_on):
        kc = FakeKeycloak(users={"alice": ALICE}, raise_on=raise_on)
        auth, audit = build(kc, FakeSecrets({"alice": SECRET}))
        with mock.patch.object(auth_mod, "totp_verify", return_value=True):
            result = auth.authenticate(AuthRequest(username="alice", password="pw123456"))
        self.assertFalse(result.accepted)
        self.assertEqual(result.reason, "backend_error")
        self.assertTrue(any(e[0] == "error" for e in audit.events))

    def test_token_failure(self):
        self._run("token")

    def test_find_user_failure(self):
        self._run("find_user")

    def test_validate_failure(self):
        self._run("validate")

    def test_groups_failure(self):
        self._run("groups")

    def test_unexpected_exception_is_backend_error(self):
        class Boom:
            def get_admin_token(self, *a, **kw):
                raise RuntimeError("unexpected")

        auth, audit = build(Boom(), FakeSecrets({}))
        result = auth.authenticate(AuthRequest(username="alice", password="pw123456"))
        self.assertFalse(result.accepted)
        self.assertEqual(result.reason, "backend_error")
        self.assertTrue(any(e[0] == "error" for e in audit.events))


if __name__ == "__main__":
    unittest.main()
