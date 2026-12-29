"""Server inventory: which group(s) may reach which target (server).

The inventory maps each target the users connect to (an IP or hostname that
appears as the RADIUS ``Called-Station-Id`` / ``NAS-IP-Address``) to the set of
Keycloak groups allowed to reach it. A user is authorized for a target only if
their Keycloak groups intersect the target's allowed groups.

File format (JSON)::

    {
      "default_policy": "deny",          // "deny" (default) or "allow"
      "servers": {
        "10.0.1.10": {"groups": ["win-servers"], "hostname": "win-db-01"},
        "10.0.2.20": {"groups": ["linux-prod"],  "hostname": "lin-web-01"}
      }
    }

Unknown targets follow ``default_policy``. The file is reloaded automatically
when its mtime changes, so operators can update access without restarting the
bridge.
"""
from __future__ import annotations

import json
import os
import threading
from typing import Dict, Iterable, List, Optional, Set


class Inventory:
    def __init__(self, path: str = ""):
        self._path = path
        self._lock = threading.RLock()
        self._servers: Dict[str, Set[str]] = {}
        self._hostnames: Dict[str, str] = {}
        self._default_policy = "deny"
        self._mtime: float = 0.0
        if path:
            self._load()

    def _load(self) -> None:
        try:
            mtime = os.path.getmtime(self._path)
        except OSError:
            mtime = 0.0
        with self._lock:
            if self._path and mtime == self._mtime:
                return  # unchanged
            servers: Dict[str, Set[str]] = {}
            hostnames: Dict[str, str] = {}
            default_policy = "deny"
            if self._path and os.path.exists(self._path):
                try:
                    with open(self._path, "r", encoding="utf-8") as fh:
                        raw = json.load(fh)
                    default_policy = raw.get("default_policy", "deny")
                    for target, cfg in (raw.get("servers", {}) or {}).items():
                        groups = set(cfg.get("groups", []) or [])
                        key = target.strip().lower()
                        servers[key] = groups
                        if cfg.get("hostname"):
                            hostnames[key] = cfg["hostname"]
                except (json.JSONDecodeError, OSError, AttributeError):
                    # Leave whatever was loaded before; do not crash the bridge.
                    servers, hostnames, default_policy = self._servers, self._hostnames, self._default_policy
            self._servers = servers
            self._hostnames = hostnames
            self._default_policy = default_policy
            self._mtime = mtime

    def reload(self) -> None:
        self._load()

    def allowed_groups(self, target: str) -> Optional[Set[str]]:
        """Return the allowed groups for a target, or None if unknown."""
        self.reload()
        with self._lock:
            return set(self._servers.get(target.strip().lower(), set())) if target.strip().lower() in self._servers else None

    def is_known(self, target: str) -> bool:
        self.reload()
        key = target.strip().lower()
        with self._lock:
            return key in self._servers

    def is_allowed(self, user_groups: Iterable[str], target: str) -> bool:
        """Whether any of the user's groups may reach the target."""
        self.reload()
        key = target.strip().lower()
        with self._lock:
            allowed = self._servers.get(key)
            policy = self._default_policy
        if allowed is None:
            return policy == "allow"
        user_set = {g for g in user_groups}
        return bool(user_set & allowed)

    def known_targets(self) -> List[str]:
        self.reload()
        with self._lock:
            return sorted(self._servers.keys())

    def describe(self, target: str) -> Dict[str, object]:
        self.reload()
        key = target.strip().lower()
        with self._lock:
            allowed = self._servers.get(key)
            return {
                "known": allowed is not None,
                "groups": sorted(allowed) if allowed is not None else [],
                "hostname": self._hostnames.get(key, ""),
                "default_policy": self._default_policy,
            }