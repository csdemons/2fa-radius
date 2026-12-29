"""Tests for environment-driven bridge configuration (twof.config)."""
import os
import unittest

from twof.config import load_config


class TestConfigDefaults(unittest.TestCase):
    def test_defaults(self):
        cfg = load_config(env={})
        self.assertEqual(cfg.listen, "0.0.0.0:8000")
        self.assertEqual(cfg.secret_provider, "keycloak")
        self.assertEqual(cfg.secret_file, "/var/lib/2f/totp-secrets.json")
        self.assertEqual(cfg.secret_key, "")
        self.assertEqual(cfg.inventory_file, "")
        self.assertEqual(cfg.audit_file, "")
        self.assertEqual(cfg.log_level, "INFO")
        self.assertTrue(cfg.require_group_match)
        self.assertFalse(cfg.deny_when_target_unknown)
        self.assertEqual(cfg.totp_digits, 6)
        self.assertEqual(cfg.totp_step, 30)
        self.assertEqual(cfg.totp_algo, "sha1")
        self.assertEqual(cfg.totp_window, 1)
        self.assertTrue(cfg.totp_required)

        kc = cfg.keycloak
        self.assertEqual(kc.url, "http://localhost:8080")
        self.assertEqual(kc.realm, "2f")
        self.assertEqual(kc.admin_user, "admin")
        self.assertEqual(kc.admin_password, "")
        self.assertEqual(kc.client_id, "2f-bridge")
        self.assertEqual(kc.client_secret, "")
        self.assertEqual(kc.admin_client_id, "admin-cli")
        self.assertEqual(kc.timeout, 10)
        self.assertTrue(kc.token_cache)

    def test_none_env_uses_os_environ(self):
        # With env=None, os.environ is consulted. Patch it so the test is
        # independent of the ambient environment.
        saved = os.environ.get("KC_REALM")
        os.environ["KC_REALM"] = "patched-realm"
        try:
            cfg = load_config()
            self.assertEqual(cfg.keycloak.realm, "patched-realm")
        finally:
            if saved is None:
                del os.environ["KC_REALM"]
            else:
                os.environ["KC_REALM"] = saved


class TestConfigParsing(unittest.TestCase):
    def test_env_overrides(self):
        cfg = load_config(env={
            "KC_URL": "http://kc:8080",
            "KC_REALM": "prod",
            "KC_ADMIN_USER": "svc",
            "KC_ADMIN_PASSWORD": "s3cret",
            "KC_CLIENT_ID": "2f-bridge",
            "KC_CLIENT_SECRET": "cs",
            "KC_ADMIN_CLIENT_ID": "admin-cli",
            "KC_TIMEOUT": "25",
            "KC_TOKEN_CACHE": "false",
            "BRIDGE_LISTEN": "0.0.0.0:9000",
            "BRIDGE_SECRET_PROVIDER": "FILE",
            "BRIDGE_SECRET_FILE": "/data/secrets.json",
            "BRIDGE_SECRET_KEY": "k",
            "BRIDGE_INVENTORY_FILE": "/data/inventory.json",
            "BRIDGE_AUDIT_FILE": "/data/audit.jsonl",
            "BRIDGE_LOG_LEVEL": "DEBUG",
            "BRIDGE_REQUIRE_GROUP_MATCH": "false",
            "BRIDGE_DENY_WHEN_TARGET_UNKNOWN": "true",
            "TOTP_DIGITS": "8",
            "TOTP_STEP": "60",
            "TOTP_ALGO": "sha256",
            "TOTP_WINDOW": "2",
            "TOTP_REQUIRED": "no",
        })
        self.assertEqual(cfg.listen, "0.0.0.0:9000")
        self.assertEqual(cfg.secret_provider, "file")  # lowercased
        self.assertEqual(cfg.secret_file, "/data/secrets.json")
        self.assertEqual(cfg.secret_key, "k")
        self.assertEqual(cfg.inventory_file, "/data/inventory.json")
        self.assertEqual(cfg.audit_file, "/data/audit.jsonl")
        self.assertEqual(cfg.log_level, "DEBUG")
        self.assertFalse(cfg.require_group_match)
        self.assertTrue(cfg.deny_when_target_unknown)
        self.assertEqual(cfg.totp_digits, 8)
        self.assertEqual(cfg.totp_step, 60)
        self.assertEqual(cfg.totp_algo, "sha256")
        self.assertEqual(cfg.totp_window, 2)
        self.assertFalse(cfg.totp_required)

        kc = cfg.keycloak
        self.assertEqual(kc.url, "http://kc:8080")
        self.assertEqual(kc.realm, "prod")
        self.assertEqual(kc.admin_user, "svc")
        self.assertEqual(kc.admin_password, "s3cret")
        self.assertEqual(kc.client_secret, "cs")
        self.assertEqual(kc.timeout, 25)
        self.assertFalse(kc.token_cache)

    def test_empty_string_is_unset(self):
        cfg = load_config(env={"KC_REALM": "", "BRIDGE_LISTEN": "",
                               "TOTP_ALGO": "", "TOTP_DIGITS": ""})
        self.assertEqual(cfg.keycloak.realm, "2f")
        self.assertEqual(cfg.listen, "0.0.0.0:8000")
        self.assertEqual(cfg.totp_algo, "sha1")
        self.assertEqual(cfg.totp_digits, 6)

    def test_url_trailing_slash_is_stripped(self):
        cfg = load_config(env={"KC_URL": "http://kc:8080/"})
        self.assertEqual(cfg.keycloak.url, "http://kc:8080")
        cfg = load_config(env={"KC_URL": "http://kc:8080///"})
        self.assertEqual(cfg.keycloak.url, "http://kc:8080")

    def test_bool_parsing(self):
        for value in ("1", "true", "TRUE", "yes", "on", " On "):
            cfg = load_config(env={"TOTP_REQUIRED": value})
            self.assertTrue(cfg.totp_required, value)
        for value in ("0", "false", "FALSE", "no", "off", "nonsense"):
            cfg = load_config(env={"TOTP_REQUIRED": value})
            self.assertFalse(cfg.totp_required, value)

    def test_int_parsing_falls_back_on_invalid(self):
        self.assertEqual(load_config(env={"TOTP_WINDOW": "x"}).totp_window, 1)
        self.assertEqual(load_config(env={"KC_TIMEOUT": "abc"}).keycloak.timeout, 10)
        self.assertEqual(load_config(env={"KC_TIMEOUT": " 15 "}).keycloak.timeout, 15)


if __name__ == "__main__":
    unittest.main()
