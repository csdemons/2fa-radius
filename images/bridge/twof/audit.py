"""Audit logging.

Every authentication attempt produces one structured JSON event on stdout
(collected by journalled/podman logs) and optionally appended to a file.

Security note: the audit record must NEVER contain the password or the TOTP
code. Only identity, source, target and the decision are recorded.
"""
from __future__ import annotations

import json
import os
import threading
import time
from typing import List, Optional


class AuditLogger:
    def __init__(self, file_path: str = ""):
        self._lock = threading.Lock()
        self._file_path = file_path
        self._fh = None
        if file_path:
            directory = os.path.dirname(file_path)
            if directory:
                os.makedirs(directory, exist_ok=True)
            self._fh = open(file_path, "a", encoding="utf-8")

    def event(self, event_type: str, **fields) -> None:
        record = {"ts": round(time.time(), 3), "event": event_type}
        record.update(fields)
        line = json.dumps(record, ensure_ascii=False, default=str)
        with self._lock:
            print(line, flush=True)
            if self._fh is not None:
                self._fh.write(line + "\n")
                self._fh.flush()

    def auth(self, username: str, client_ip: Optional[str],
             target: Optional[str], accepted: bool, reason: str = "",
             groups: Optional[List[str]] = None, nas_ip: Optional[str] = None,
             service_type: Optional[str] = None, totp_ok: Optional[bool] = None,
             password_ok: Optional[bool] = None) -> None:
        self.event(
            "auth",
            username=username,
            client_ip=client_ip,
            target=target,
            accepted=accepted,
            reason=reason,
            groups=list(groups or []),
            nas_ip=nas_ip,
            service_type=service_type,
            totp_ok=totp_ok,
            password_ok=password_ok,
        )

    def error(self, event_type: str, **fields) -> None:
        self.event(event_type, **fields)

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                self._fh.close()
                self._fh = None