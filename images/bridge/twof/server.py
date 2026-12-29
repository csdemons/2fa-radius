"""HTTP surface of the bridge, built on the Python standard library only.

Endpoints:
  GET  /health   -> 200 {"status": "ok"}
  GET  /version  -> 200 {"version": "..."}
  POST /auth     -> runs the 2FA decision; returns {"accept": bool, ...}

The /auth contract is what FreeRADIUS (or any other RADIUS proxy) calls:

  Request (JSON)::

      {
        "username": "alice",
        "password": "secret123456",
        "calling_station": "10.0.0.5",
        "called_station": "10.0.1.10",
        "nas_ip": "10.0.0.1",
        "service_type": "Framed",
        "nas_identifier": "linux-web-01"
      }

  Response (JSON)::

      {"accept": true,  "reason": "ok",
       "reply_attributes": {"2f-User": "alice", "2f-Groups": "linux-prod"}}
      {"accept": false, "reason": "invalid_totp", "reply_attributes": {}}

  HTTP status codes::

      200  accepted
      401  rejected (authenticator returned ``accept: false``)
      400  bad request / invalid JSON
      404  unknown route
      503  internal error (fail closed)

FreeRADIUS (rlm_rest) maps 2xx to Access-Accept and 401/403 to Access-Reject,
so the accept/reject decision is carried by the status code. The JSON body
still contains the boolean and the human-readable reason.
"""
from __future__ import annotations

import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

from . import __version__
from .auth import Authenticator
from .models import AuthRequest

log = logging.getLogger("twof.bridge")

MAX_BODY = 64 * 1024  # 64 KiB is plenty for an auth request


class BridgeHandler(BaseHTTPRequestHandler):
    server_version = "2f-bridge/" + __version__
    authenticator: Optional[Authenticator] = None  # set on the server instance

    def log_message(self, fmt, *args):  # route access logs through logging
        log.info("%s - %s", self.client_address[0], fmt % args)

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802 (http.server API)
        if self.path == "/health":
            self._send(200, {"status": "ok"})
        elif self.path == "/version":
            self._send(200, {"version": __version__})
        else:
            self._send(404, {"error": "not_found"})

    def do_POST(self):  # noqa: N802
        if self.path != "/auth":
            self._send(404, {"error": "not_found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY:
            self._send(400, {"accept": False, "error": "bad_request"})
            return
        try:
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send(400, {"accept": False, "error": "invalid_json"})
            return
        if not isinstance(data, dict):
            self._send(400, {"accept": False, "error": "invalid_json"})
            return

        req = AuthRequest(
            username=data.get("username", ""),
            password=data.get("password", ""),
            nas_ip=data.get("nas_ip", ""),
            calling_station=data.get("calling_station", ""),
            called_station=data.get("called_station", ""),
            service_type=data.get("service_type", ""),
            nas_identifier=data.get("nas_identifier", ""),
            raw=data,
        )

        try:
            result = self.server.authenticator.authenticate(req)  # type: ignore
        except Exception as exc:  # pragma: no cover - defensive
            log.exception("authenticator crashed: %r", exc)
            self._send(503, {"accept": False, "reason": "backend_error",
                             "reply_attributes": {}})
            return

        status = 200 if result.accepted else 401
        self._send(status, {
            "accept": result.accepted,
            "reason": result.reason,
            "reply_attributes": result.reply_attributes,
        })


class BridgeServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, authenticator: Authenticator):
        self.authenticator = authenticator
        super().__init__(addr, BridgeHandler)


def serve(config, authenticator: Authenticator) -> None:
    host, port = config.listen.split(":", 1)
    server = BridgeServer((host, int(port)), authenticator)
    log.info("bridge listening on %s", config.listen)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()