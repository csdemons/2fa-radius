"""Bridge configuration loaded from environment variables.

Everything is optional with sane defaults so the service boots in dev mode and
is fully controllable in production via the quadlet EnvironmentFile.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


@dataclass
class KeycloakConfig:
    url: str = "http://localhost:8080"
    realm: str = "2f"
    admin_user: str = "admin"
    admin_password: str = ""
    # Confidential client used for the password-grant validation of end users.
    client_id: str = "2f-bridge"
    client_secret: str = ""
    # Client used to obtain the admin token for the Admin REST API.
    admin_client_id: str = "admin-cli"
    timeout: int = 10
    token_cache: bool = True


@dataclass
class BridgeConfig:
    listen: str = "0.0.0.0:8000"
    # Secret storage backend: "keycloak" (read from Keycloak Admin API) or
    # "file" (local JSON store; see twof.secrets).
    secret_provider: str = "keycloak"
    secret_file: str = "/var/lib/2f/totp-secrets.json"
    secret_key: str = ""                 # optional Fernet key (enables encryption)
    inventory_file: str = ""             # group -> server mapping JSON
    audit_file: str = ""                 # optional audit log file (else stdout only)
    log_level: str = "INFO"
    # Enforce that the user's groups authorize the target server.
    require_group_match: bool = True
    # Reject when the target server cannot be identified (fail-closed helper).
    deny_when_target_unknown: bool = False
    keycloak: KeycloakConfig = field(default_factory=KeycloakConfig)
    totp_digits: int = 6
    totp_step: int = 30
    totp_algo: str = "sha1"
    totp_window: int = 1
    totp_required: bool = True           # TOTP is mandatory for every login


def load_config(env: "os._Environ | None" = None) -> BridgeConfig:
    """Build a BridgeConfig. ``env`` is injectable for tests (defaults to os.environ)."""
    e = env if env is not None else os.environ

    def getenv(name, default=""):
        v = e.get(name)
        return default if v is None or v == "" else v

    kc = KeycloakConfig(
        url=getenv("KC_URL", "http://localhost:8080").rstrip("/"),
        realm=getenv("KC_REALM", "2f"),
        admin_user=getenv("KC_ADMIN_USER", "admin"),
        admin_password=getenv("KC_ADMIN_PASSWORD", ""),
        client_id=getenv("KC_CLIENT_ID", "2f-bridge"),
        client_secret=getenv("KC_CLIENT_SECRET", ""),
        admin_client_id=getenv("KC_ADMIN_CLIENT_ID", "admin-cli"),
        timeout=_int_from(e, "KC_TIMEOUT", 10),
        token_cache=_bool_from(e, "KC_TOKEN_CACHE", True),
    )
    return BridgeConfig(
        listen=getenv("BRIDGE_LISTEN", "0.0.0.0:8000"),
        secret_provider=getenv("BRIDGE_SECRET_PROVIDER", "keycloak").lower(),
        secret_file=getenv("BRIDGE_SECRET_FILE", "/var/lib/2f/totp-secrets.json"),
        secret_key=getenv("BRIDGE_SECRET_KEY", ""),
        inventory_file=getenv("BRIDGE_INVENTORY_FILE", ""),
        audit_file=getenv("BRIDGE_AUDIT_FILE", ""),
        log_level=getenv("BRIDGE_LOG_LEVEL", "INFO"),
        require_group_match=_bool_from(e, "BRIDGE_REQUIRE_GROUP_MATCH", True),
        deny_when_target_unknown=_bool_from(e, "BRIDGE_DENY_WHEN_TARGET_UNKNOWN", False),
        keycloak=kc,
        totp_digits=_int_from(e, "TOTP_DIGITS", 6),
        totp_step=_int_from(e, "TOTP_STEP", 30),
        totp_algo=getenv("TOTP_ALGO", "sha1"),
        totp_window=_int_from(e, "TOTP_WINDOW", 1),
        totp_required=_bool_from(e, "TOTP_REQUIRED", True),
    )


def _bool_from(e, name, default):
    raw = e.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _int_from(e, name, default):
    raw = e.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default