"""Bridge data models."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class AuthRequest:
    """A normalized authentication request coming from FreeRADIUS.

    ``password`` is the *combined* value typed by the user in the single
    password field: ``<password><6-digit TOTP>``. Splitting happens in the
    orchestrator, not here, so the model stays a faithful transport object.
    """
    username: str
    password: str
    nas_ip: Optional[str] = None                 # RADIUS client / target server IP
    calling_station: Optional[str] = None        # client (source) IP, if supplied
    called_station: Optional[str] = None         # target server, if supplied
    service_type: Optional[str] = None           # e.g. Framed / Terminal / Authenticated-Session
    nas_identifier: Optional[str] = None
    raw: Dict = field(default_factory=dict)

    @property
    def client_ip(self) -> Optional[str]:
        return self.calling_station or self.nas_ip

    @property
    def target(self) -> Optional[str]:
        """Best-effort identification of the server being accessed."""
        return self.called_station or self.nas_ip


@dataclass
class AuthResult:
    """Outcome of an authentication attempt."""
    accepted: bool
    reason: str = ""
    groups: List[str] = field(default_factory=list)
    reply_attributes: Dict[str, str] = field(default_factory=dict)

    @staticmethod
    def ok(groups: Optional[List[str]] = None, **attrs: str) -> "AuthResult":
        return AuthResult(True, "ok", list(groups or []), dict(attrs))

    @staticmethod
    def fail(reason: str, **attrs: str) -> "AuthResult":
        return AuthResult(False, reason, [], dict(attrs))