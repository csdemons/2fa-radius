"""TOTP secret providers.

The platform needs the user's Base32 TOTP secret to verify the code that the
user appends to their password. Two backends are provided behind one
interface so the product works regardless of the D-002 spike outcome:

  * ``KeycloakSecretProvider`` — reads the secret from the Keycloak Admin API
    (preferred; single source of truth).
  * ``FileSecretProvider`` — a local JSON store used as a fallback / for
    environments where the secret cannot be read back from Keycloak.

The file store is protected by restrictive file permissions (0600). If a
``secret_key`` is supplied and the optional ``cryptography`` package is
installed, secrets are encrypted at rest with Fernet; otherwise they are
stored in plaintext and the operator is expected to rely on filesystem /
disk encryption. For production, an external secret manager (Vault, etc.) is
recommended — swap in a new provider implementing :class:`SecretProvider`.
"""
from __future__ import annotations

import json
import os
import threading
from typing import Dict, Optional

from .keycloak import KeycloakClient, KeycloakError


class SecretProvider:
    """Interface: return the Base32 TOTP secret for a username, or None."""

    def get_secret(self, username: str) -> Optional[str]:
        raise NotImplementedError

    def set_secret(self, username: str, secret_b32: str) -> None:
        raise NotImplementedError

    def delete_secret(self, username: str) -> None:
        raise NotImplementedError


class KeycloakSecretProvider(SecretProvider):
    def __init__(self, client: KeycloakClient, admin_user: str, admin_password: str,
                 admin_client_id: str = "admin-cli"):
        self._kc = client
        self._admin_user = admin_user
        self._admin_password = admin_password
        self._admin_client_id = admin_client_id
        self._user_cache: Dict[str, Optional[str]] = {}

    def _token(self) -> str:
        return self._kc.get_admin_token(
            self._admin_user, self._admin_password,
            client_id=self._admin_client_id)

    def _user_id(self, username: str) -> Optional[str]:
        if username not in self._user_cache:
            try:
                user = self._kc.find_user(username, self._token())
            except KeycloakError:
                raise
            self._user_cache[username] = user.get("id") if user else None
        return self._user_cache[username]

    def get_secret(self, username: str) -> Optional[str]:
        user_id = self._user_id(username)
        if not user_id:
            return None
        return self._kc.get_totp_secret(user_id, self._token())

    def set_secret(self, username: str, secret_b32: str) -> None:
        raise NotImplementedError(
            "provisioning TOTP through the bridge is not supported; use the "
            "portal or Keycloak admin console")

    def delete_secret(self, username: str) -> None:
        raise NotImplementedError


class FileSecretProvider(SecretProvider):
    """JSON file store with optional Fernet encryption at rest."""

    def __init__(self, path: str, secret_key: str = ""):
        self._path = path
        self._lock = threading.RLock()
        self._data: Dict[str, str] = {}
        self._mtime: float = 0.0
        self._fernet = self._make_fernet(secret_key)
        self._load()

    @staticmethod
    def _make_fernet(secret_key: str):
        if not secret_key:
            return None
        try:
            from cryptography.fernet import Fernet  # type: ignore
            return Fernet(secret_key.encode("utf-8"))
        except Exception:
            # Missing or invalid key material: fall back to plaintext and let
            # the operator know via the audit/log stream.
            print("[secrets] WARNING: BRIDGE_SECRET_KEY set but cryptography "
                  "unavailable; storing TOTP secrets in plaintext", flush=True)
            return None

    def _load(self) -> None:
        try:
            mtime = os.path.getmtime(self._path)
        except OSError:
            mtime = 0.0
        if not os.path.exists(self._path):
            self._data = {}
            self._mtime = mtime
            return
        try:
            with open(self._path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        except (json.JSONDecodeError, OSError):
            self._data = {}
            self._mtime = mtime
            return
        if not isinstance(raw, dict):
            self._data = {}
            self._mtime = mtime
            return
        result: Dict[str, str] = {}
        for user, value in raw.items():
            if self._fernet is not None:
                try:
                    result[user] = self._fernet.decrypt(value.encode()).decode()
                except Exception:
                    continue
            else:
                result[user] = value
        self._data = result
        self._mtime = mtime

    def _reload_if_changed(self) -> None:
        """Pick up secrets written by the admin portal without a restart."""
        try:
            mtime = os.path.getmtime(self._path)
        except OSError:
            mtime = 0.0
        if mtime != self._mtime:
            self._load()

    def _persist(self) -> None:
        directory = os.path.dirname(self._path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        out: Dict[str, str] = {}
        for user, secret in self._data.items():
            if self._fernet is not None:
                out[user] = self._fernet.encrypt(secret.encode()).decode()
            else:
                out[user] = secret
        tmp = self._path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(out, fh)
        os.replace(tmp, self._path)
        try:
            os.chmod(self._path, 0o600)
        except OSError:
            pass
        try:
            self._mtime = os.path.getmtime(self._path)
        except OSError:
            self._mtime = 0.0

    def get_secret(self, username: str) -> Optional[str]:
        with self._lock:
            self._reload_if_changed()
            return self._data.get(username)

    def set_secret(self, username: str, secret_b32: str) -> None:
        with self._lock:
            self._data[username] = secret_b32
            self._persist()

    def delete_secret(self, username: str) -> None:
        with self._lock:
            self._data.pop(username, None)
            self._persist()


def build_secret_provider(cfg, keycloak_client: Optional[KeycloakClient] = None) -> SecretProvider:
    """Factory selecting the provider from config.

    ``keycloak_client`` is required when ``secret_provider == "keycloak"``.
    """
    if cfg.secret_provider == "file":
        return FileSecretProvider(cfg.secret_file, cfg.secret_key)
    if cfg.secret_provider == "keycloak":
        if keycloak_client is None:
            raise ValueError("keycloak_client is required for the keycloak secret provider")
        kc = cfg.keycloak
        return KeycloakSecretProvider(
            keycloak_client, kc.admin_user, kc.admin_password, kc.admin_client_id)
    raise ValueError(f"unknown secret_provider: {cfg.secret_provider}")
