"""Minimal Keycloak client built on the standard library (urllib).

Responsibilities:
  * obtain and cache an admin token (password grant against admin-cli),
  * look up a user by username and read their enabled/disabled state,
  * read the user's group memberships,
  * read the user's TOTP secret from the Admin API (best effort — the exact
    JSON layout depends on the Keycloak version; see spikes/keycloak-totp-secret),
  * validate an end-user password via the OpenID Connect password grant.

The client is deliberately dependency-free and raises :class:`KeycloakError`
on transport failures so the orchestrator can fail closed.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple


class KeycloakError(Exception):
    """Transport or protocol error talking to Keycloak."""

    def __init__(self, message: str, status: Optional[int] = None,
                 body: Optional[object] = None):
        super().__init__(message)
        self.status = status
        self.body = body


# Password-grant outcome categories used by the orchestrator.
PASSWORD_OK = "ok"                 # credentials accepted
PASSWORD_NEEDS_OTP = "needs_otp"   # password correct, OTP additionally required
PASSWORD_INVALID = "invalid"       # wrong username or password
PASSWORD_ERROR = "error"           # anything else (fail closed)

_OTP_HINTS = ("one-time password", "one time password", "otp", "totp",
              "required action", "update password", "update_password",
              "configure totp", "configure otp")
_INVALID_HINTS = ("invalid user credentials", "invalid credentials",
                  "invalid grant", "invalid_grant", "user not found",
                  "account not found")


class KeycloakClient:
    def __init__(self, url: str, realm: str, timeout: int = 10):
        self.url = url.rstrip("/")
        self.realm = realm
        self.timeout = timeout
        self._admin_token: Optional[str] = None
        self._admin_token_exp: float = 0.0

    # ------------------------------------------------------------------ http
    def _build_url(self, path: str, params: Optional[Dict] = None) -> str:
        url = self.url + path
        if params:
            items = {k: v for k, v in params.items() if v is not None}
            if items:
                url += "?" + urllib.parse.urlencode(items)
        return url

    def _request(self, method: str, path: str, *, params: Optional[Dict] = None,
                 headers: Optional[Dict] = None, json_body: Optional[object] = None,
                 form: Optional[Dict] = None,
                 timeout: Optional[int] = None) -> Tuple[int, object]:
        data = None
        hdrs = {"Accept": "application/json"}
        if headers:
            hdrs.update(headers)
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        elif form is not None:
            data = urllib.parse.urlencode(form).encode("utf-8")
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        req = urllib.request.Request(
            self._build_url(path, params), data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
                return resp.status, self._maybe_json(raw)
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")
            return exc.code, self._maybe_json(raw)
        except urllib.error.URLError as exc:
            raise KeycloakError(f"network error: {exc.reason}")
        except Exception as exc:  # noqa: BLE001 — fail closed upstream
            raise KeycloakError(f"unexpected error: {exc}")

    @staticmethod
    def _maybe_json(raw: str):
        if not raw:
            return {}
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return {"_raw": raw}

    # --------------------------------------------------------------- tokens
    def get_admin_token(self, user: str, password: str, *,
                        client_id: str = "admin-cli", force: bool = False) -> str:
        now = time.time()
        if (self._admin_token and not force
                and now < self._admin_token_exp - 30):
            return self._admin_token
        status, data = self._request(
            "POST", f"/realms/{self.realm}/protocol/openid-connect/token",
            form={
                "grant_type": "password",
                "client_id": client_id,
                "username": user,
                "password": password,
            })
        if status != 200 or not isinstance(data, dict) or "access_token" not in data:
            raise KeycloakError("failed to obtain admin token", status, data)
        self._admin_token = data["access_token"]
        self._admin_token_exp = now + int(data.get("expires_in", 60))
        return self._admin_token

    def _auth(self, token: str) -> Dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    # ---------------------------------------------------------------- users
    def find_user(self, username: str, token: str) -> Optional[Dict]:
        """Return the user object for an exact username match, or None."""
        status, data = self._request(
            "GET", f"/admin/realms/{self.realm}/users",
            params={"username": username, "exact": "true", "briefRepresentation": "false"},
            headers=self._auth(token))
        if status != 200:
            raise KeycloakError("user lookup failed", status, data)
        if isinstance(data, list) and data:
            return data[0]
        return None

    def get_user_groups(self, user_id: str, token: str) -> List[str]:
        """Return the names of the groups the user is a direct member of."""
        status, data = self._request(
            "GET", f"/admin/realms/{self.realm}/users/{user_id}/groups",
            headers=self._auth(token))
        if status != 200:
            raise KeycloakError("group lookup failed", status, data)
        names: List[str] = []
        if isinstance(data, list):
            for grp in data:
                if isinstance(grp, dict) and "name" in grp:
                    names.append(grp["name"])
        return names

    def get_credentials(self, user_id: str, token: str) -> List[Dict]:
        status, data = self._request(
            "GET", f"/admin/realms/{self.realm}/users/{user_id}/credentials",
            headers=self._auth(token))
        if status != 200:
            # Some Keycloak versions forbid reading credentials without the
            # view-credential role; surface it but do not crash the caller.
            raise KeycloakError("credential lookup failed", status, data)
        return data if isinstance(data, list) else []

    def get_totp_secret(self, user_id: str, token: str) -> Optional[str]:
        """Best-effort extraction of the Base32 TOTP secret from credentials.

        The credential JSON layout varies across Keycloak releases, so we probe
        the known locations. Returns None when no OTP credential is present.
        """
        creds = self.get_credentials(user_id, token)
        for cred in creds:
            if not isinstance(cred, dict):
                continue
            ctype = str(cred.get("type", "")).lower()
            if ctype not in ("otp", "totp"):
                continue
            secret = self._extract_secret(cred)
            if secret:
                return secret
        return None

    @staticmethod
    def _extract_secret(cred: Dict) -> Optional[str]:
        candidates = []
        # secretData is often a JSON-encoded string.
        secret_data = cred.get("secretData")
        if isinstance(secret_data, str):
            try:
                secret_data = json.loads(secret_data)
            except json.JSONDecodeError:
                secret_data = {"value": secret_data}
        if isinstance(secret_data, dict):
            for key in ("secret", "value", "totpSecret", "otpSecret"):
                if secret_data.get(key):
                    candidates.append(secret_data[key])
        for key in ("value", "secret"):
            if cred.get(key):
                candidates.append(cred[key])
        config = cred.get("config")
        if isinstance(config, dict):
            for key in ("totpSecret", "otpSecret", "secret"):
                if config.get(key):
                    candidates.append(config[key])
        for cand in candidates:
            if isinstance(cand, str) and cand.strip():
                return cand.strip()
        return None

    # ---------------------------------------------------- password validate
    def validate_password(self, username: str, password: str, *,
                          client_id: str, client_secret: str = "") -> str:
        """Validate end-user credentials via the OIDC password grant.

        Returns one of PASSWORD_OK / PASSWORD_NEEDS_OTP / PASSWORD_INVALID /
        PASSWORD_ERROR. The grant is used purely for validation; any issued
        token is discarded.
        """
        form = {
            "grant_type": "password",
            "client_id": client_id,
            "username": username,
            "password": password,
        }
        if client_secret:
            form["client_secret"] = client_secret
        status, data = self._request(
            "POST", f"/realms/{self.realm}/protocol/openid-connect/token", form=form)
        if status == 200 and isinstance(data, dict) and "access_token" in data:
            return PASSWORD_OK
        desc = ""
        if isinstance(data, dict):
            desc = str(data.get("error_description", "") or data.get("error", "")).lower()
        if any(hint in desc for hint in _OTP_HINTS):
            return PASSWORD_NEEDS_OTP
        if any(hint in desc for hint in _INVALID_HINTS):
            return PASSWORD_INVALID
        return PASSWORD_ERROR