"""Tests for the server-group inventory (twof.inventory).

The inventory maps each RADIUS target (Called-Station-Id / NAS-IP-Address) to
the set of Keycloak groups allowed to reach it. These tests pin the real
contract of :class:`twof.inventory.Inventory`:

* target keys are matched case-insensitively (lowercased on load/lookup),
* group names are matched case-sensitively (NOT lowercased),
* unknown targets fall through ``default_policy``,
* a malformed file never crashes the bridge (fail closed),
* the file is hot-reloaded when its mtime changes.
"""
import json
import os
import tempfile
import unittest

from twof.inventory import Inventory


def write_inventory(path, data):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
        fh.flush()
        os.fsync(fh.fileno())


class InventoryTestCase(unittest.TestCase):
    """Base class providing a temp inventory file and an mtime helper."""

    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        self.addCleanup(os.unlink, self.path)

    def write(self, data):
        write_inventory(self.path, data)

    def touch(self):
        """Bump mtime by 1s so the hot-reload check is deterministic."""
        st = os.stat(self.path)
        os.utime(self.path, ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))


class TestInventoryBasics(InventoryTestCase):
    def setUp(self):
        super().setUp()
        self.write({
            "default_policy": "deny",
            "servers": {
                "10.0.0.5": {"groups": ["linux-prod"], "hostname": "srv5"},
                "10.0.0.6": {"groups": ["win-servers", "dmz"]},
            },
        })
        self.inv = Inventory(self.path)

    def test_is_known(self):
        self.assertTrue(self.inv.is_known("10.0.0.5"))
        self.assertTrue(self.inv.is_known("10.0.0.6"))
        self.assertFalse(self.inv.is_known("10.0.0.99"))
        self.assertFalse(self.inv.is_known(""))

    def test_target_key_is_case_insensitive(self):
        # Target keys are lowercased, so hostnames match regardless of case.
        self.write({"servers": {"Web-01": {"groups": ["linux-prod"]}}})
        self.touch()
        inv = Inventory(self.path)
        self.assertTrue(inv.is_known("web-01"))
        self.assertTrue(inv.is_known("WEB-01"))
        self.assertTrue(inv.is_allowed(["linux-prod"], "Web-01"))

    def test_allowed_groups_returns_set_or_none(self):
        groups = self.inv.allowed_groups("10.0.0.6")
        self.assertIsInstance(groups, set)
        self.assertEqual(groups, {"win-servers", "dmz"})
        self.assertIsNone(self.inv.allowed_groups("10.0.0.99"))

    def test_groups_are_case_sensitive(self):
        # Unlike target keys, group names are NOT lowercased. "Linux-Prod"
        # stays as-is, so it will not match a user that is in "linux-prod".
        # Inventory group names must exactly match Keycloak group names.
        self.write({"servers": {"10.0.0.7": {"groups": ["Linux-Prod"]}}})
        self.touch()
        inv = Inventory(self.path)
        self.assertEqual(inv.allowed_groups("10.0.0.7"), {"Linux-Prod"})
        self.assertFalse(inv.is_allowed(["linux-prod"], "10.0.0.7"))
        self.assertTrue(inv.is_allowed(["Linux-Prod"], "10.0.0.7"))

    def test_is_allowed_group_match(self):
        self.assertTrue(self.inv.is_allowed(["linux-prod"], "10.0.0.5"))
        self.assertTrue(self.inv.is_allowed(["win-servers", "other"], "10.0.0.6"))
        self.assertFalse(self.inv.is_allowed(["linux-prod"], "10.0.0.6"))
        self.assertFalse(self.inv.is_allowed([], "10.0.0.6"))
        self.assertFalse(self.inv.is_allowed(["linux-prod"], ""))

    def test_unknown_target_uses_default_policy_deny(self):
        self.assertFalse(self.inv.is_allowed(["linux-prod"], "10.0.0.99"))
        self.assertFalse(self.inv.is_allowed(["linux-prod"], "unknown-host"))

    def test_default_policy_allow(self):
        self.write({"default_policy": "allow",
                    "servers": {"10.0.0.5": {"groups": ["linux-prod"]}}})
        self.touch()
        inv = Inventory(self.path)
        # Unknown target is governed by the default policy.
        self.assertTrue(inv.is_allowed(["linux-prod"], "10.0.0.99"))
        # A known target still requires a group intersection.
        self.assertTrue(inv.is_allowed(["linux-prod"], "10.0.0.5"))
        self.assertFalse(inv.is_allowed(["other"], "10.0.0.5"))

    def test_describe(self):
        d = self.inv.describe("10.0.0.5")
        self.assertEqual(d["known"], True)
        self.assertEqual(d["groups"], ["linux-prod"])
        self.assertEqual(d["hostname"], "srv5")
        self.assertEqual(d["default_policy"], "deny")
        u = self.inv.describe("10.0.0.99")
        self.assertEqual(u["known"], False)
        self.assertEqual(u["groups"], [])
        self.assertEqual(u["hostname"], "")

    def test_known_targets_sorted(self):
        self.assertEqual(self.inv.known_targets(), ["10.0.0.5", "10.0.0.6"])

    def test_empty_path_is_empty_inventory(self):
        inv = Inventory()
        self.assertFalse(inv.is_known("10.0.0.5"))
        self.assertFalse(inv.is_allowed(["g"], "10.0.0.5"))
        self.assertIsNone(inv.allowed_groups("10.0.0.5"))
        self.assertEqual(inv.known_targets(), [])


class TestInventoryHotReload(InventoryTestCase):
    def test_reload_picks_up_changes(self):
        self.write({"servers": {"10.0.0.5": {"groups": ["old"]}}})
        inv = Inventory(self.path)
        self.assertTrue(inv.is_allowed(["old"], "10.0.0.5"))

        self.write({"servers": {"10.0.0.5": {"groups": ["new"]}}})
        self.touch()

        self.assertFalse(inv.is_allowed(["old"], "10.0.0.5"))
        self.assertTrue(inv.is_allowed(["new"], "10.0.0.5"))

    def test_broken_reload_keeps_previous_state(self):
        self.write({"servers": {"10.0.0.5": {"groups": ["old"]}}})
        inv = Inventory(self.path)
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("{broken")
        self.touch()
        # A broken reload must not crash and must keep the previous state.
        self.assertTrue(inv.is_allowed(["old"], "10.0.0.5"))

    def test_bad_json_first_load_is_empty_and_denies(self):
        # A malformed file on first load does not raise; it yields an empty
        # inventory that denies everything (fail closed).
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        inv = Inventory(self.path)
        self.assertFalse(inv.is_known("10.0.0.5"))
        self.assertFalse(inv.is_allowed(["linux-prod"], "10.0.0.5"))
        self.assertIsNone(inv.allowed_groups("10.0.0.5"))


if __name__ == "__main__":
    unittest.main()
