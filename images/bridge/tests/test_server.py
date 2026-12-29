"""HTTP tests for the bridge server (twof.server).

Spawns a real :class:`twof.server.BridgeServer` on an ephemeral port with a
fake authenticator and talks to it over urllib, covering:

* GET /health and GET /version,
* POST /auth accept / reject, including reply_attributes,
* 404 for unknown routes,
* 400 for an empty / malformed / non-object JSON body,
* 503 with ``accept: false`` when the authenticator raises (fail closed).
"""
import json
import threading
import unittest
import urllib.error
import urllib.request

from twof import __version__
from twof.models import AuthResult
from twof.server import BridgeServer


class FakeAuthenticator:
    def __init__(self, result=None, exc=None):
        self.result = result if result is not None else AuthResult.fail("denied")
        self.exc = exc
        self.calls = []

    def authenticate(self, req):
        self.calls.append(req)
        if self.exc is not None:
            raise self.exc
        return self.result


class ServerTestBase(unittest.TestCase):
    authenticator = None  # override in subclasses

    def setUp(self):
        self.auth = self.authenticator or FakeAuthenticator()
        self.server = BridgeServer(("127.0.0.1", 0), self.auth)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:%d" % self.server.server_port

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def request(self, method, path, body=None):
        data = None
        headers = {}
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data,
                                     headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def get(self, path):
        return self.request("GET", path)

    def post(self, path, body):
        return self.request("POST", path, body)


class TestHealthAndRouting(ServerTestBase):
    def test_health(self):
        status, data = self.get("/health")
        self.assertEqual(status, 200)
        self.assertEqual(data, {"status": "ok"})

    def test_version(self):
        status, data = self.get("/version")
        self.assertEqual(status, 200)
        self.assertEqual(data, {"version": __version__})

    def test_unknown_get_is_404(self):
        status, data = self.get("/nope")
        self.assertEqual(status, 404)
        self.assertEqual(data, {"error": "not_found"})

    def test_unknown_post_is_404(self):
        status, data = self.post("/nope", {"username": "alice"})
        self.assertEqual(status, 404)
        self.assertEqual(data, {"error": "not_found"})
        self.assertEqual(self.auth.calls, [])


class TestAuthEndpoint(ServerTestBase):
    def setUp(self):
        super().setUp()

    def test_accept_returns_200_and_reply_attributes(self):
        self.auth.result = AuthResult.ok(
            groups=["linux-prod", "ops"],
            **{"2f-User": "alice", "2f-Groups": "linux-prod,ops",
               "Reply-Message": "welcome"})
        status, data = self.post("/auth", {
            "username": "alice",
            "password": "secret123456",
            "calling_station": "10.1.1.1",
            "called_station": "10.0.0.5",
            "nas_ip": "10.0.0.1",
            "service_type": "Framed",
            "nas_identifier": "linux-web-01",
        })
        self.assertEqual(status, 200)
        self.assertTrue(data["accept"])
        self.assertEqual(data["reason"], "ok")
        self.assertEqual(data["reply_attributes"]["2f-User"], "alice")
        self.assertEqual(data["reply_attributes"]["2f-Groups"], "linux-prod,ops")

        # The handler must have normalised the JSON into an AuthRequest.
        self.assertEqual(len(self.auth.calls), 1)
        req = self.auth.calls[0]
        self.assertEqual(req.username, "alice")
        self.assertEqual(req.password, "secret123456")
        self.assertEqual(req.calling_station, "10.1.1.1")
        self.assertEqual(req.called_station, "10.0.0.5")
        self.assertEqual(req.nas_ip, "10.0.0.1")
        self.assertEqual(req.service_type, "Framed")
        self.assertEqual(req.nas_identifier, "linux-web-01")
        self.assertIsInstance(req.raw, dict)

    def test_reject_returns_401_with_reason(self):
        self.auth.result = AuthResult.fail("invalid_totp")
        status, data = self.post("/auth", {"username": "alice",
                                           "password": "secret000000"})
        # 401 is what rlm_rest maps to Access-Reject (fail closed).
        self.assertEqual(status, 401)
        self.assertFalse(data["accept"])
        self.assertEqual(data["reason"], "invalid_totp")
        self.assertEqual(data["reply_attributes"], {})

    def test_missing_fields_default_to_empty_strings(self):
        self.auth.result = AuthResult.fail("no_username")
        status, _ = self.post("/auth", {})
        self.assertEqual(status, 401)
        req = self.auth.calls[0]
        self.assertEqual(req.username, "")
        self.assertEqual(req.password, "")
        self.assertEqual(req.nas_ip, "")
        self.assertEqual(req.called_station, "")

    def test_invalid_json_returns_400(self):
        status, data = self.post("/auth", b"not json at all")
        self.assertEqual(status, 400)
        self.assertEqual(data, {"accept": False, "error": "invalid_json"})
        self.assertEqual(self.auth.calls, [])

    def test_non_object_json_returns_400(self):
        status, data = self.post("/auth", b"[1, 2, 3]")
        self.assertEqual(status, 400)
        self.assertEqual(data, {"accept": False, "error": "invalid_json"})

    def test_empty_body_returns_400_bad_request(self):
        status, data = self.post("/auth", b"")
        self.assertEqual(status, 400)
        self.assertEqual(data, {"accept": False, "error": "bad_request"})


class TestAuthenticatorCrash(ServerTestBase):
    authenticator = FakeAuthenticator(exc=RuntimeError("boom"))

    def test_crash_returns_503_accept_false(self):
        status, data = self.post("/auth", {"username": "alice",
                                           "password": "secret123456"})
        self.assertEqual(status, 503)
        self.assertFalse(data["accept"])
        self.assertEqual(data["reason"], "backend_error")
        self.assertEqual(data["reply_attributes"], {})


if __name__ == "__main__":
    unittest.main()
