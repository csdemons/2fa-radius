"""TOTP/HOTP (RFC 4226 / RFC 6238) — standard library only.

Used by the bridge to verify one-time codes. Secrets are Base32-encoded,
exactly as produced by authenticator apps (FreeOTP, Aegis, Google
Authenticator) and stored by Keycloak for its OTP credential.

The implementation is intentionally dependency-free so the bridge image stays
slim and the offline build never needs pip.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets as _secrets
import struct
import time
from dataclasses import dataclass
from typing import Optional

# Keycloak's built-in OTP credential uses HmacSHA1 by default; SHA-256/512 are
# supported for forward compatibility.
_ALGOS = {
    "sha1": hashlib.sha1,
    "sha256": hashlib.sha256,
    "sha512": hashlib.sha512,
    "md5": hashlib.md5,
}

DEFAULT_STEP = 30
DEFAULT_DIGITS = 6
DEFAULT_ALGO = "sha1"


class TotpError(ValueError):
    """Raised when a secret or code is malformed."""


def _normalize_secret(secret_b32: str) -> bytes:
    """Base32 -> raw bytes, tolerant of spaces, lower case and missing padding."""
    if secret_b32 is None:
        raise TotpError("secret is None")
    cleaned = "".join(str(secret_b32).split()).upper().replace("=", "").replace("-", "")
    if not cleaned:
        raise TotpError("empty secret")
    pad = (-len(cleaned)) % 8
    try:
        return base64.b32decode(cleaned + "=" * pad, casefold=True)
    except Exception as exc:  # base64 raises a variety of errors
        raise TotpError(f"invalid base32 secret: {exc}") from exc


def hotp(secret: bytes, counter: int, digits: int = DEFAULT_DIGITS,
         algo: str = DEFAULT_ALGO) -> str:
    """RFC 4226 HMAC-Based One-Time Password."""
    if algo not in _ALGOS:
        raise TotpError(f"unsupported algorithm: {algo}")
    msg = struct.pack(">Q", int(counter))
    mac = hmac.new(secret, msg, _ALGOS[algo]).digest()
    offset = mac[-1] & 0x0F
    truncated = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(truncated % (10 ** digits)).zfill(digits)


def totp(secret_b32: str, t: Optional[float] = None, *,
         digits: int = DEFAULT_DIGITS, step: int = DEFAULT_STEP,
         algo: str = DEFAULT_ALGO) -> str:
    """RFC 6238 Time-Based One-Time Password for a given instant (default: now)."""
    secret = _normalize_secret(secret_b32)
    now = time.time() if t is None else t
    counter = int(now // step)
    return hotp(secret, counter, digits, algo)


def verify(secret_b32: str, code: str, *, window: int = 1,
           digits: int = DEFAULT_DIGITS, step: int = DEFAULT_STEP,
           algo: str = DEFAULT_ALGO, t: Optional[float] = None) -> bool:
    """Verify ``code`` against the current time step and ``window`` neighbours.

    The window absorbs clock drift between the client authenticator and the
    server. Comparison is constant-time.
    """
    if not code or not isinstance(code, str):
        return False
    code = code.strip()
    if not code.isdigit() or len(code) != digits:
        return False
    secret = _normalize_secret(secret_b32)
    now = time.time() if t is None else t
    counter = int(now // step)
    for drift in range(-window, window + 1):
        candidate = hotp(secret, counter + drift, digits, algo)
        if hmac.compare_digest(candidate, code):
            return True
    return False


@dataclass
class TotpConfig:
    """Resolved TOTP parameters (kept as a small value object for injection)."""
    digits: int = DEFAULT_DIGITS
    step: int = DEFAULT_STEP
    algo: str = DEFAULT_ALGO
    window: int = 1

    def verify(self, secret_b32: str, code: str, t: Optional[float] = None) -> bool:
        return verify(secret_b32, code, window=self.window, digits=self.digits,
                      step=self.step, algo=self.algo, t=t)

    def generate_secret(self, nbytes: int = 20) -> str:
        """Generate a fresh Base32 secret for provisioning (portal)."""
        raw = _secrets.token_bytes(nbytes)
        return base64.b32encode(raw).decode("ascii").rstrip("=")