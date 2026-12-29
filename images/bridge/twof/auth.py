"""Authentication orchestrator.

Turns a single RADIUS ``User-Password`` that contains ``<password><TOTP>`` into
a full 2FA + authorization decision:

  1. Split the credential into password + TOTP code.
  2. Look the user up in Keycloak (disabled / missing user => reject, which is
     how instant revocation works).
  3. Validate the password against Keycloak.
  4. Verify the TOTP code against the user's secret.
  5. Check the user's groups against the server inventory for the target.

Every step fails closed: any backend error rejects the request. The password
and TOTP are never logged.
"""
from __future__ import annotations

import time
from typing import List, Optional, Tuple

from .audit import AuditLogger
from .config import BridgeConfig
from .inventory import Inventory
from .keycloak import (
    KeycloakClient, KeycloakError,
    PASSWORD_OK, PASSWORD_NEEDS_OTP, PASSWORD_INVALID, PASSWORD_ERROR,
)
from .models import AuthRequest, AuthResult
from .secrets import SecretProvider
from .totp import TotpConfig, TotpError, verify as totp_verify


def split_credentials(password: str, digits: int = 6) -> Tuple[str, Optional[str]]:
    """Split ``<password><TOTP>`` into (password, otp).

    The last ``digits`` characters are treated as the TOTP code when they are
    all digits and a non-empty password remains. Returns ``(password, None)``
    when no OTP is present (the caller decides whether that is fatal).
    """
    password = password or ""
    if len(password) > digits and password[-digits:].isdigit():
        return password[:-digits], password[-digits:]
    return password, None


class Authenticator:
    def __init__(self, config: BridgeConfig, keycloak: KeycloakClient,
                 secret_provider: SecretProvider, inventory: Optional[Inventory],
                 audit: AuditLogger, totp: Optional[TotpConfig] = None):
        self.config = config
        self.kc = keycloak
        self.secrets = secret_provider
        self.inventory = inventory
        self.audit = audit
        self.totp = totp or TotpConfig(
            digits=config.totp_digits, step=config.totp_step,
            algo=config.totp_algo, window=config.totp_window)

    def authenticate(self, req: AuthRequest) -> AuthResult:
        username = (req.username or "").strip()
        client_ip = req.client_ip
        target = req.target
        start = time.time()

        if not username:
            self.audit.auth(username or "-", client_ip, target, False,
                            reason="no_username")
            return AuthResult.fail("no_username")

        password, otp = split_credentials(password=req.password or "",
                                          digits=self.totp.digits)
        groups: List[str] = []
        password_ok = False
        totp_ok = False

        try:
            # 1. User lookup (revocation: disabled/missing => reject).
            token = self.kc.get_admin_token(
                self.config.keycloak.admin_user,
                self.config.keycloak.admin_password,
                client_id=self.config.keycloak.admin_client_id)
            user = self.kc.find_user(username, token)
            if user is None:
                self.audit.auth(username, client_ip, target, False,
                                reason="user_not_found")
                return AuthResult.fail("user_not_found")
            if not user.get("enabled", False):
                self.audit.auth(username, client_ip, target, False,
                                reason="user_disabled")
                return AuthResult.fail("user_disabled")

            # 2. Password validation.
            pw_status = self.kc.validate_password(
                username, password,
                client_id=self.config.keycloak.client_id,
                client_secret=self.config.keycloak.client_secret)
            if pw_status == PASSWORD_INVALID:
                self.audit.auth(username, client_ip, target, False,
                                reason="invalid_password")
                return AuthResult.fail("invalid_password")
            if pw_status == PASSWORD_ERROR:
                self.audit.error("keycloak_password_error", username=username,
                                 target=target)
                return AuthResult.fail("backend_error")
            password_ok = pw_status in (PASSWORD_OK, PASSWORD_NEEDS_OTP)

            # 3. TOTP verification.
            secret = self.secrets.get_secret(username)
            if otp:
                if not secret:
                    self.audit.auth(username, client_ip, target, False,
                                    reason="totp_not_enrolled",
                                    password_ok=password_ok, totp_ok=False)
                    return AuthResult.fail("totp_not_enrolled")
                try:
                    totp_ok = totp_verify(
                        secret, otp, window=self.totp.window,
                        digits=self.totp.digits, step=self.totp.step,
                        algo=self.totp.algo)
                except (TotpError, ValueError):
                    totp_ok = False
                if not totp_ok:
                    self.audit.auth(username, client_ip, target, False,
                                    reason="invalid_totp",
                                    password_ok=password_ok, totp_ok=False)
                    return AuthResult.fail("invalid_totp")
            else:
                # No OTP present in the credential.
                if self.config.totp_required or secret:
                    self.audit.auth(username, client_ip, target, False,
                                    reason="totp_required",
                                    password_ok=password_ok, totp_ok=False)
                    return AuthResult.fail("totp_required")

            # 4. Groups + inventory authorization.
            groups = self.kc.get_user_groups(user["id"], token)
            if self.config.require_group_match and self.inventory is not None:
                if self.config.deny_when_target_unknown and not target:
                    self.audit.auth(username, client_ip, target, False,
                                    reason="target_unknown", groups=groups,
                                    password_ok=password_ok, totp_ok=totp_ok)
                    return AuthResult.fail("target_unknown", groups=groups)
                if not self.inventory.is_allowed(groups, target):
                    self.audit.auth(username, client_ip, target, False,
                                    reason="target_denied", groups=groups,
                                    password_ok=password_ok, totp_ok=totp_ok)
                    return AuthResult.fail("target_denied", groups=groups)

        except KeycloakError as exc:
            self.audit.error("keycloak_error", message=str(exc),
                             status=exc.status, username=username, target=target)
            return AuthResult.fail("backend_error")
        except Exception as exc:  # fail closed on anything unexpected
            self.audit.error("unexpected_error", message=repr(exc),
                             username=username, target=target)
            return AuthResult.fail("backend_error")

        attrs = {
            "2f-User": username,
            "2f-Groups": ",".join(groups),
            "Reply-Message": "2FA authenticated",
        }
        self.audit.auth(username, client_ip, target, True, reason="ok",
                        groups=groups, nas_ip=req.nas_ip,
                        service_type=req.service_type, password_ok=password_ok,
                        totp_ok=totp_ok)
        return AuthResult.ok(groups=groups, **attrs)