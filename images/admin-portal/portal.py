#!/usr/bin/env python3
"""2f Admin Portal — stdlib-only server-rendered UI for Keycloak + inventory.

Auth: OIDC authorization-code flow against Keycloak (client PORTAL_CLIENT_ID).
The access token's realm_access.roles must contain PORTAL_REQUIRED_ROLE
("2f-admin"). Admin REST calls use an admin-cli password grant performed by
KEYCLOAK_ADMIN_USER (a realm user with realm-management/realm-admin).

Pages:
  /              dashboard
  /users         list/search users, create user
  /users/<id>    enable/disable, reset password, groups, TOTP, sessions, delete
  /groups        list/create/delete groups
  /inventory     read-only view of inventory.json

Only the Python standard library is used; no pip packages.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import secrets as _secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional, Tuple


def _env(name: str, default: str = "") -> str:
    value = os.environ.get(name)
    return default if value is None or value == "" else value


KC_URL = _env("KEYCLOAK_URL", "http://localhost:8080").rstrip("/")
# URL Keycloak, который видит браузер администратора (за nginx). Для
# серверных вызовов (token exchange, Admin API) используется KC_URL.
KC_PUBLIC_URL = _env("KEYCLOAK_PUBLIC_URL", KC_URL).rstrip("/")
REALM = _env("KEYCLOAK_REALM", "2f")
CLIENT_ID = _env("PORTAL_CLIENT_ID", "2f-portal")
CLIENT_SECRET = _env("PORTAL_CLIENT_SECRET", "change-me-portal-secret")
BASE_URL = _env("PORTAL_BASE_URL", "http://localhost:3000").rstrip("/")
SESSION_SECRET = _env("PORTAL_SESSION_SECRET", "change-me-session-secret").encode("utf-8")
ADMIN_USER = _env("KEYCLOAK_ADMIN_USER", "2f-svc")
ADMIN_PASSWORD = _env("KEYCLOAK_ADMIN_PASSWORD", "change-me")
ADMIN_CLIENT_ID = _env("KEYCLOAK_ADMIN_CLIENT_ID", "admin-cli")
REQUIRED_ROLE = _env("PORTAL_REQUIRED_ROLE", "2f-admin")
INVENTORY_FILE = _env("PORTAL_INVENTORY_FILE", "")
SECRETS_FILE = _env("PORTAL_SECRETS_FILE", "")
LISTEN = _env("PORTAL_LISTEN", "0.0.0.0:3000")

SESSION_COOKIE = "2f_sess"
SESSION_TTL = 8 * 3600
MAX_FORM = 256 * 1024


# --------------------------------------------------------------------- http
def http_json(method: str, url: str, token: Optional[str] = None, body=None,
              form=None, timeout: int = 10):
    data = None
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    elif form is not None:
        data = urllib.parse.urlencode(form).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            parsed = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = {"_raw": raw}
        return exc.code, parsed
    except Exception as exc:  # noqa: BLE001 — fail closed
        return 0, {"error": str(exc)}


_token_lock = threading.Lock()
_admin = {"token": None, "exp": 0.0}


def get_admin_token() -> Tuple[Optional[str], str]:
    with _token_lock:
        now = time.time()
        if _admin["token"] and now < _admin["exp"] - 30:
            return _admin["token"], ""
        status, data = http_json(
            "POST",
            f"{KC_URL}/realms/{urllib.parse.quote(REALM, safe='')}/protocol/openid-connect/token",
            form={"grant_type": "password", "client_id": ADMIN_CLIENT_ID,
                  "username": ADMIN_USER, "password": ADMIN_PASSWORD})
        if status == 200 and isinstance(data, dict) and data.get("access_token"):
            _admin["token"] = data["access_token"]
            _admin["exp"] = now + int(data.get("expires_in", 60))
            return _admin["token"], ""
        return None, f"admin token: HTTP {status} {data}"


def kc(method: str, path: str, body=None):
    token, err = get_admin_token()
    if token is None:
        return 0, {"error": err}
    base = f"{KC_URL}/admin/realms/{urllib.parse.quote(REALM, safe='')}"
    return http_json(method, base + path, token=token, body=body)


# ------------------------------------------------------------------ sessions
def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def sign_session(payload: dict) -> str:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(SESSION_SECRET, raw, hashlib.sha256).hexdigest()
    return _b64e(raw) + "." + sig


def verify_session(value: str) -> Optional[dict]:
    if not value or "." not in value:
        return None
    raw_b64, sig = value.rsplit(".", 1)
    try:
        raw = _b64d(raw_b64)
    except Exception:  # noqa: BLE001
        return None
    expected = hmac.new(SESSION_SECRET, raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return None
    try:
        payload = json.loads(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(payload, dict) or int(payload.get("exp", 0)) < time.time():
        return None
    return payload


_state_lock = threading.Lock()
_states: Dict[str, float] = {}


def new_state() -> str:
    st = _secrets.token_urlsafe(24)
    with _state_lock:
        now = time.time()
        for key in [k for k, v in _states.items() if v < now]:
            _states.pop(key, None)
        _states[st] = now + 300
    return st


def pop_state(st: str) -> bool:
    with _state_lock:
        exp = _states.pop(st, None)
    return exp is not None and exp >= time.time()


def jwt_payload(token: str) -> dict:
    try:
        return json.loads(_b64d(token.split(".")[1]).decode("utf-8"))
    except Exception:  # noqa: BLE001
        return {}


def token_roles(payload: dict) -> List[str]:
    realm_access = payload.get("realm_access")
    roles = realm_access.get("roles") if isinstance(realm_access, dict) else None
    return [r for r in roles if isinstance(r, str)] if isinstance(roles, list) else []


# -------------------------------------------------------------- local files
def read_secrets() -> Dict[str, str]:
    if not SECRETS_FILE or not os.path.exists(SECRETS_FILE):
        return {}
    try:
        with open(SECRETS_FILE, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    return {k: v for k, v in raw.items() if isinstance(k, str) and isinstance(v, str)}


def write_secrets(data: Dict[str, str]) -> None:
    directory = os.path.dirname(SECRETS_FILE)
    if directory:
        os.makedirs(directory, exist_ok=True)
    tmp = SECRETS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    os.replace(tmp, SECRETS_FILE)
    try:
        os.chmod(SECRETS_FILE, 0o600)
    except OSError:
        pass


def new_totp_secret() -> str:
    return base64.b32encode(_secrets.token_bytes(20)).decode("ascii").rstrip("=")


def read_inventory() -> Optional[dict]:
    if not INVENTORY_FILE or not os.path.exists(INVENTORY_FILE):
        return None
    try:
        with open(INVENTORY_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


# ---------------------------------------------------------------------- html
def esc(value) -> str:
    return html.escape(str(value), quote=True)


STYLE = (
    "body{font-family:system-ui,sans-serif;background:#10141c;color:#e6e6e6;margin:0}"
    "nav{background:#1a2130;padding:.7rem 1.2rem;display:flex;gap:1rem;align-items:center;"
    "border-bottom:1px solid #2c3648}"
    "nav a{color:#9fc3ff;text-decoration:none}nav .who{margin-left:auto;color:#9aa7bd}"
    "main{max-width:960px;margin:1.5rem auto;padding:0 1rem}"
    "h1,h2{font-weight:600}table{width:100%;border-collapse:collapse;margin:1rem 0}"
    "th,td{text-align:left;padding:.45rem .6rem;border-bottom:1px solid #2c3648}"
    "a{color:#9fc3ff}code{background:#0d1117;padding:.1rem .35rem;border-radius:4px}"
    "input,select,button{background:#0d1117;color:#e6e6e6;border:1px solid #2c3648;"
    "border-radius:6px;padding:.35rem .5rem}button{cursor:pointer;background:#1f3a5f}"
    "button.danger{background:#5f1f1f}.card{background:#1a2130;border:1px solid #2c3648;"
    "border-radius:10px;padding:1rem 1.2rem;margin:1rem 0}.muted{color:#9aa7bd}"
    "label{display:inline-block;margin:.15rem .8rem .15rem 0}.ok{color:#7ee787}"
    ".bad{color:#ff7b72}"
)


def layout(title: str, body: str, session: Optional[dict] = None) -> str:
    nav = ""
    if session:
        nav = (
            '<nav><a href="/">Дашборд</a> <a href="/users">Пользователи</a> '
            '<a href="/groups">Группы</a> <a href="/inventory">Инвентарь</a>'
            f'<span class="who">{esc(session.get("u", ""))}</span> '
            '<a href="/logout">Выход</a></nav>'
        )
    return (
        '<!doctype html><html lang="ru"><head><meta charset="utf-8">'
        f"<title>{esc(title)} — 2f</title><style>{STYLE}</style></head><body>"
        f"{nav}<main>{body}</main></body></html>"
    )


def notice(text: str, error: bool = False) -> str:
    cls = "bad" if error else "ok"
    return f'<p class="{cls}">{esc(text)}</p>'


# ------------------------------------------------------------------- handler
class PortalHandler(BaseHTTPRequestHandler):
    server_version = "2f-portal/1.0"

    def log_message(self, fmt, *args):
        print("%s - %s" % (self.client_address[0], fmt % args), flush=True)

    # ---- low level
    def _send(self, status: int, body: bytes, content_type: str = "text/html; charset=utf-8",
              headers: Optional[dict] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _html(self, status: int, content: str, session: Optional[dict] = None,
              headers: Optional[dict] = None) -> None:
        self._send(status, content.encode("utf-8"), headers=headers)

    def _json(self, status: int, payload: dict) -> None:
        self._send(status, json.dumps(payload).encode("utf-8"), "application/json")

    def _redirect(self, location: str, cookie: Optional[str] = None) -> None:
        headers = {"Location": location}
        if cookie is not None:
            headers["Set-Cookie"] = cookie
        self._send(302, b"", headers=headers)

    def _cookie(self, value: str, max_age: int) -> str:
        secure = "; Secure" if BASE_URL.startswith("https://") else ""
        return (f"{SESSION_COOKIE}={value}; Path=/; HttpOnly; SameSite=Lax; "
                f"Max-Age={max_age}{secure}")

    def _session(self) -> Optional[dict]:
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            name, _, value = part.strip().partition("=")
            if name == SESSION_COOKIE:
                return verify_session(value.strip())
        return None

    def _read_form(self, length: int) -> Dict[str, List[str]]:
        body = self.rfile.read(length).decode("utf-8", "replace") if length > 0 else ""
        return urllib.parse.parse_qs(body, keep_blank_values=True)

    @staticmethod
    def _f1(form: Dict[str, List[str]], name: str, default: str = "") -> str:
        values = form.get(name)
        return values[0] if values else default

    # ---- GET
    def do_GET(self):  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        if path == "/health":
            self._json(200, {"status": "ok"})
            return
        if path == "/login":
            self._login()
            return
        if path == "/callback":
            self._callback(query)
            return
        if path == "/logout":
            self._redirect("/", cookie=self._cookie("", 0))
            return
        sess = self._session()
        if sess is None:
            self._redirect("/login")
            return
        if path == "/":
            self._dashboard(sess)
        elif path == "/users":
            self._users(query, sess)
        elif path.startswith("/users/"):
            self._user_detail(urllib.parse.unquote(path[len("/users/"):]), sess)
        elif path == "/groups":
            self._groups(sess)
        elif path == "/inventory":
            self._inventory(sess)
        else:
            self._html(404, layout("Не найдено", "<h1>404</h1>", sess), sess)

    # ---- POST
    def do_POST(self):  # noqa: N802
        sess = self._session()
        if sess is None:
            self._html(403, layout("Нет доступа", "<h1>Требуется вход</h1>"))
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_FORM:
            self._html(400, layout("Ошибка", "<h1>Некорректный запрос</h1>", sess), sess)
            return
        form = self._read_form(length)
        if not hmac.compare_digest(self._f1(form, "csrf"), str(sess.get("csrf", ""))):
            self._html(403, layout("Ошибка", "<h1>CSRF-токен не совпал</h1>", sess), sess)
            return
        path = urllib.parse.urlsplit(self.path).path
        if path == "/users/create":
            self._create_user(form, sess)
        elif path == "/groups/create":
            self._create_group(form, sess)
        elif path.startswith("/groups/"):
            uid = path[len("/groups/"):]
            if uid.endswith("/delete"):
                self._delete_group(urllib.parse.unquote(uid[:-len("/delete")]), sess)
            else:
                self._html(404, layout("Не найдено", "<h1>404</h1>", sess), sess)
        elif path.startswith("/users/"):
            rest = path[len("/users/"):]
            uid_raw, _, action = rest.partition("/")
            uid = urllib.parse.unquote(uid_raw)
            if action == "enabled":
                self._set_enabled(uid, form, sess)
            elif action == "password":
                self._reset_password(uid, form, sess)
            elif action == "groups":
                self._set_groups(uid, form, sess)
            elif action == "delete":
                self._delete_user(uid, sess)
            elif action == "sessions-logout":
                self._logout_sessions(uid, sess)
            elif action == "totp":
                self._totp_action(form, sess)
            else:
                self._html(404, layout("Не найдено", "<h1>404</h1>", sess), sess)
        else:
            self._html(404, layout("Не найдено", "<h1>404</h1>", sess), sess)

    # ---- OIDC
    def _login(self) -> None:
        state = new_state()
        params = urllib.parse.urlencode({
            "client_id": CLIENT_ID,
            "response_type": "code",
            "scope": "openid profile email",
            "redirect_uri": BASE_URL + "/callback",
            "state": state,
        })
        url = f"{KC_PUBLIC_URL}/realms/{urllib.parse.quote(REALM, safe='')}/protocol/openid-connect/auth?{params}"
        self._redirect(url)

    def _callback(self, query: Dict[str, List[str]]) -> None:
        state = (query.get("state") or [""])[0]
        code = (query.get("code") or [""])[0]
        if not code or not pop_state(state):
            self._html(400, layout("Ошибка входа", "<h1>Некорректный state/code</h1>"))
            return
        status, data = http_json(
            "POST",
            f"{KC_URL}/realms/{urllib.parse.quote(REALM, safe='')}/protocol/openid-connect/token",
            form={"grant_type": "authorization_code", "code": code,
                  "redirect_uri": BASE_URL + "/callback",
                  "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET})
        if status != 200 or not isinstance(data, dict) or not data.get("access_token"):
            self._html(401, layout("Ошибка входа",
                                   f"<h1>Token exchange failed: HTTP {esc(status)}</h1>"))
            return
        payload = jwt_payload(data["access_token"])
        username = payload.get("preferred_username") or payload.get("sub") or "?"
        roles = token_roles(payload)
        if REQUIRED_ROLE not in roles:
            self._html(403, layout("Доступ запрещён",
                                   f"<h1>Нужна роль {esc(REQUIRED_ROLE)}</h1>"))
            return
        sess_payload = {"u": username, "r": roles, "csrf": _secrets.token_urlsafe(16),
                        "exp": int(time.time()) + SESSION_TTL}
        self._redirect("/", cookie=self._cookie(sign_session(sess_payload), SESSION_TTL))

    # ---- pages
    def _dashboard(self, sess: dict) -> None:
        uc_status, uc_data = kc("GET", "/users/count")
        n_users = str(uc_data) if uc_status == 200 and isinstance(uc_data, int) else "?"
        gc_status, groups = kc("GET", "/groups")
        n_groups = str(len(groups)) if gc_status == 200 and isinstance(groups, list) else "?"
        inv = read_inventory()
        n_servers = str(len(inv.get("servers", {}))) if isinstance(inv, dict) else "?"
        body = (
            f"<h1>2f — Admin Portal</h1>"
            f"<div class=\"card\"><p>Пользователей: <b>{esc(n_users)}</b>, "
            f"групп: <b>{esc(n_groups)}</b>, серверов в inventory: <b>{esc(n_servers)}</b>.</p>"
            f"<p class=\"muted\">Realm: {esc(REALM)} · роли: {esc(', '.join(sess.get('r', [])))}</p></div>"
            f"<div class=\"card\"><h2>Быстрые действия</h2>"
            f"<p><a href=\"/users\">Пользователи</a> · <a href=\"/groups\">Группы</a> · "
            f"<a href=\"/inventory\">Инвентарь серверов</a></p></div>"
        )
        self._html(200, layout("Дашборд", body, sess), sess)

    def _users(self, query: Dict[str, List[str]], sess: dict) -> None:
        q = (query.get("q") or [""])[0].strip()
        path = "/users?briefRepresentation=true&max=200"
        if q:
            path += "&search=" + urllib.parse.quote(q)
        status, data = kc("GET", path)
        users = data if status == 200 and isinstance(data, list) else []
        rows = []
        for user in users:
            if not isinstance(user, dict):
                continue
            uid = user.get("id", "")
            enabled = user.get("enabled", False)
            rows.append(
                f"<tr><td><a href=\"/users/{esc(urllib.parse.quote(str(uid), safe=''))}\">"
                f"{esc(user.get('username', ''))}</a></td><td>{esc(user.get('email', ''))}</td>"
                f"<td class=\"{'ok' if enabled else 'bad'}\">{'да' if enabled else 'нет'}</td></tr>")
        table = ("<table><tr><th>Логин</th><th>Email</th><th>Включён</th></tr>"
                 + "".join(rows) + "</table>")
        if status != 200:
            table = notice(f"Не удалось получить пользователей: HTTP {status}", True)
        csrf = esc(sess["csrf"])
        body = (
            f"<h1>Пользователи</h1>"
            f"<form method=\"get\" action=\"/users\"><input name=\"q\" value=\"{esc(q)}\" "
            f"placeholder=\"поиск\"><button>Найти</button></form>{table}"
            f"<div class=\"card\"><h2>Создать пользователя</h2>"
            f"<form method=\"post\" action=\"/users/create\">"
            f"<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">"
            f"<input name=\"username\" placeholder=\"логин\" required> "
            f"<input name=\"email\" placeholder=\"email\"> "
            f"<input name=\"firstName\" placeholder=\"имя\"> "
            f"<input name=\"lastName\" placeholder=\"фамилия\"> "
            f"<input name=\"password\" type=\"password\" placeholder=\"пароль\"> "
            f"<button>Создать</button></form></div>"
        )
        self._html(200, layout("Пользователи", body, sess), sess)

    def _user_detail(self, uid: str, sess: dict) -> None:
        uid_q = urllib.parse.quote(uid, safe="")
        status, user = kc("GET", f"/users/{uid_q}")
        if status != 200 or not isinstance(user, dict):
            self._html(404, layout("Не найден", "<h1>Пользователь не найден</h1>", sess), sess)
            return
        username = str(user.get("username", ""))
        enabled = bool(user.get("enabled", False))
        csrf = esc(sess["csrf"])
        uid_esc = esc(uid_q)

        st_ug, cur_groups = kc("GET", f"/users/{uid_q}/groups")
        current = cur_groups if st_ug == 200 and isinstance(cur_groups, list) else []
        cur_ids = {g.get("id") for g in current if isinstance(g, dict)}
        st_ag, all_groups = kc("GET", "/groups")
        all_groups = all_groups if st_ag == 200 and isinstance(all_groups, list) else []
        boxes = []
        for grp in all_groups:
            if not isinstance(grp, dict):
                continue
            gid = grp.get("id", "")
            checked = " checked" if gid in cur_ids else ""
            boxes.append(f"<label><input type=\"checkbox\" name=\"group\" value=\"{esc(gid)}\""
                         f"{checked}> {esc(grp.get('name', ''))}</label>")
        groups_form = (
            f"<form method=\"post\" action=\"/users/{uid_esc}/groups\">"
            f"<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">"
            + ("".join(boxes) or "<span class=\"muted\">групп нет</span>")
            + " <button>Сохранить группы</button></form>")

        secrets_map = read_secrets()
        secret = secrets_map.get(username)
        if SECRETS_FILE:
            if secret:
                uri = (f"otpauth://totp/2f:{urllib.parse.quote(username)}?secret={secret}"
                       f"&issuer=2f&algorithm=SHA1&digits=6&period=30")
                totp_html = (
                    f"<p class=\"ok\">TOTP-секрет задан:</p><p><code>{esc(secret)}</code></p>"
                    f"<p class=\"muted\">otpauth URI:</p><p><code>{esc(uri)}</code></p>"
                    f"<form method=\"post\" action=\"/users/{uid_esc}/totp\">"
                    f"<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">"
                    f"<input type=\"hidden\" name=\"uid\" value=\"{uid_esc}\">"
                    f"<input type=\"hidden\" name=\"username\" value=\"{esc(username)}\">"
                    f"<input type=\"hidden\" name=\"action\" value=\"delete\">"
                    f"<button class=\"danger\">Удалить TOTP-секрет</button></form>")
            else:
                totp_html = (
                    "<p class=\"bad\">TOTP-секрет не задан (пользователь не сможет войти).</p>"
                    f"<form method=\"post\" action=\"/users/{uid_esc}/totp\">"
                    f"<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">"
                    f"<input type=\"hidden\" name=\"uid\" value=\"{uid_esc}\">"
                    f"<input type=\"hidden\" name=\"username\" value=\"{esc(username)}\">"
                    f"<input type=\"hidden\" name=\"action\" value=\"generate\">"
                    f"<button>Сгенерировать TOTP-секрет</button></form>")
        else:
            totp_html = ("<p class=\"muted\">PORTAL_SECRETS_FILE не настроен — "
                         "TOTP-секреты управляются вне портала.</p>")

        body = (
            f"<h1>{esc(username)}</h1>"
            f"<p class=\"muted\">id: <code>{esc(uid)}</code> · "
            f"{'включён' if enabled else 'отключён'}</p>"
            f"<div class=\"card\"><h2>Статус и отзыв</h2>"
            f"<form method=\"post\" action=\"/users/{uid_esc}/enabled\">"
            f"<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">"
            f"<input type=\"hidden\" name=\"enabled\" value=\"{'0' if enabled else '1'}\">"
            f"<button>{'Отключить' if enabled else 'Включить'}</button></form>"
            f"<form method=\"post\" action=\"/users/{uid_esc}/sessions-logout\">"
            f"<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">"
            f"<button>Разлогинить все сессии</button></form>"
            f"<form method=\"post\" action=\"/users/{uid_esc}/delete\" "
            f"onsubmit=\"return confirm('Удалить пользователя?')\">"
            f"<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">"
            f"<button class=\"danger\">Удалить пользователя</button></form></div>"
            f"<div class=\"card\"><h2>Сбросить пароль</h2>"
            f"<form method=\"post\" action=\"/users/{uid_esc}/password\">"
            f"<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">"
            f"<input name=\"password\" type=\"password\" required> "
            f"<label><input type=\"checkbox\" name=\"temporary\" value=\"1\"> временный</label> "
            f"<button>Задать пароль</button></form></div>"
            f"<div class=\"card\"><h2>Группы (группы серверов)</h2>{groups_form}</div>"
            f"<div class=\"card\"><h2>TOTP</h2>{totp_html}</div>"
        )
        self._html(200, layout(username, body, sess), sess)

    def _groups(self, sess: dict) -> None:
        status, groups = kc("GET", "/groups")
        groups = groups if status == 200 and isinstance(groups, list) else []
        csrf = esc(sess["csrf"])
        rows = []
        for grp in groups:
            if not isinstance(grp, dict):
                continue
            gid = grp.get("id", "")
            gid_esc = esc(urllib.parse.quote(str(gid), safe=""))
            rows.append(
                f"<tr><td>{esc(grp.get('name', ''))}</td><td>{esc(grp.get('path', ''))}</td>"
                f"<td><form method=\"post\" action=\"/groups/{gid_esc}/delete\" "
                f"onsubmit=\"return confirm('Удалить группу?')\">"
                f"<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">"
                f"<button class=\"danger\">Удалить</button></form></td></tr>")
        table = ("<table><tr><th>Имя</th><th>Путь</th><th></th></tr>"
                 + "".join(rows) + "</table>")
        if status != 200:
            table = notice(f"Не удалось получить группы: HTTP {status}", True)
        body = (
            f"<h1>Группы</h1><p class=\"muted\">Группы Keycloak = группы серверов "
            f"(используются в inventory).</p>{table}"
            f"<div class=\"card\"><h2>Создать группу</h2>"
            f"<form method=\"post\" action=\"/groups/create\">"
            f"<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">"
            f"<input name=\"name\" placeholder=\"имя группы\" required> "
            f"<button>Создать</button></form></div>"
        )
        self._html(200, layout("Группы", body, sess), sess)

    def _inventory(self, sess: dict) -> None:
        inv = read_inventory()
        if inv is None:
            body = ("<h1>Инвентарь</h1>"
                    + notice("PORTAL_INVENTORY_FILE не настроен или файл некорректен.", True))
        else:
            servers = inv.get("servers", {})
            policy = inv.get("default_policy", "deny")
            rows = []
            if isinstance(servers, dict):
                for target in sorted(servers):
                    cfg = servers.get(target) if isinstance(servers.get(target), dict) else {}
                    grps = cfg.get("groups", []) if isinstance(cfg, dict) else []
                    if isinstance(grps, list):
                        grps_text = ", ".join(str(g) for g in grps)
                    else:
                        grps_text = str(grps)
                    host = cfg.get("hostname", "") if isinstance(cfg, dict) else ""
                    rows.append(f"<tr><td><code>{esc(target)}</code></td>"
                                f"<td>{esc(host)}</td><td>{esc(grps_text)}</td></tr>")
            body = (
                f"<h1>Инвентарь серверов</h1>"
                f"<p class=\"muted\">default_policy: <b>{esc(policy)}</b> "
                f"(изменяется только в файле inventory.json)</p>"
                f"<table><tr><th>Target (NAS-IP / Called-Station-Id)</th><th>Hostname</th>"
                f"<th>Группы</th></tr>{''.join(rows)}</table>"
            )
        self._html(200, layout("Инвентарь", body, sess), sess)

    # ---- mutations
    def _create_user(self, form: Dict[str, List[str]], sess: dict) -> None:
        username = self._f1(form, "username").strip()
        password = self._f1(form, "password")
        if not username:
            self._redirect("/users")
            return
        payload = {
            "username": username,
            "enabled": True,
            "email": self._f1(form, "email").strip(),
            "firstName": self._f1(form, "firstName").strip(),
            "lastName": self._f1(form, "lastName").strip(),
        }
        status, data = kc("POST", "/users", body=payload)
        if status not in (201, 204):
            self._html(400, layout("Ошибка",
                                   f"<h1>Не удалось создать пользователя: HTTP {esc(status)}</h1>"
                                   f"<p class=\"muted\">{esc(str(data)[:500])}</p>", sess), sess)
            return
        st, found = kc("GET", "/users?exact=true&username=" + urllib.parse.quote(username))
        uid = found[0].get("id") if st == 200 and isinstance(found, list) and found else None
        if uid and password:
            kc("PUT", f"/users/{urllib.parse.quote(str(uid), safe='')}/reset-password",
               body={"type": "password", "value": password, "temporary": False})
        if uid:
            self._redirect("/users/" + urllib.parse.quote(str(uid), safe=""))
        else:
            self._redirect("/users")

    def _set_enabled(self, uid: str, form: Dict[str, List[str]], sess: dict) -> None:
        uid_q = urllib.parse.quote(uid, safe="")
        want = self._f1(form, "enabled") == "1"
        st, user = kc("GET", f"/users/{uid_q}")
        if st == 200 and isinstance(user, dict):
            user["enabled"] = want
            kc("PUT", f"/users/{uid_q}", body=user)
        self._redirect("/users/" + uid_q)

    def _reset_password(self, uid: str, form: Dict[str, List[str]], sess: dict) -> None:
        uid_q = urllib.parse.quote(uid, safe="")
        password = self._f1(form, "password")
        if password:
            kc("PUT", f"/users/{uid_q}/reset-password",
               body={"type": "password", "value": password,
                     "temporary": self._f1(form, "temporary") == "1"})
        self._redirect("/users/" + uid_q)

    def _set_groups(self, uid: str, form: Dict[str, List[str]], sess: dict) -> None:
        uid_q = urllib.parse.quote(uid, safe="")
        target = {g for g in form.get("group", []) if isinstance(g, str) and g}
        st, cur = kc("GET", f"/users/{uid_q}/groups")
        current = cur if st == 200 and isinstance(cur, list) else []
        cur_ids = {g.get("id") for g in current if isinstance(g, dict)}
        for gid in cur_ids - target:
            kc("DELETE", f"/users/{uid_q}/groups/{urllib.parse.quote(str(gid), safe='')}")
        for gid in target - cur_ids:
            kc("PUT", f"/users/{uid_q}/groups/{urllib.parse.quote(str(gid), safe='')}")
        self._redirect("/users/" + uid_q)

    def _delete_user(self, uid: str, sess: dict) -> None:
        kc("DELETE", "/users/" + urllib.parse.quote(uid, safe=""))
        self._redirect("/users")

    def _logout_sessions(self, uid: str, sess: dict) -> None:
        uid_q = urllib.parse.quote(uid, safe="")
        kc("DELETE", f"/users/{uid_q}/sessions")
        self._redirect("/users/" + uid_q)

    def _totp_action(self, form: Dict[str, List[str]], sess: dict) -> None:
        username = self._f1(form, "username").strip()
        action = self._f1(form, "action")
        uid_q = self._f1(form, "uid")
        if SECRETS_FILE and username:
            data = read_secrets()
            if action == "generate":
                data[username] = new_totp_secret()
            elif action == "delete":
                data.pop(username, None)
            write_secrets(data)
        self._redirect("/users/" + uid_q if uid_q else "/users")

    def _create_group(self, form: Dict[str, List[str]], sess: dict) -> None:
        name = self._f1(form, "name").strip()
        if name:
            kc("POST", "/groups", body={"name": name})
        self._redirect("/groups")

    def _delete_group(self, gid: str, sess: dict) -> None:
        kc("DELETE", "/groups/" + urllib.parse.quote(gid, safe=""))
        self._redirect("/groups")


def serve() -> None:
    host, port = LISTEN.split(":", 1)
    server = ThreadingHTTPServer((host, int(port)), PortalHandler)
    server.daemon_threads = True
    print(f"2f admin portal listening on {LISTEN}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    serve()
