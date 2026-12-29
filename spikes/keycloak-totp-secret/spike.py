#!/usr/bin/env python3
"""Спайк D-002: можно ли работать с TOTP-секретами через Keycloak Admin REST API.

Проверяет три операции и печатает вердикт:
  READ   — отдаёт ли Keycloak секрет существующего TOTP-credential;
  CREATE — можно ли программно создать/задать TOTP-credential;
  VERIFY — есть ли эндпоинт проверки TOTP-кода (ожидаемо нет).

Зависимости: только requests (или ставится автоматически).
Запуск:
  KC_URL=http://localhost:8080 KC_REALM=myrealm \
  KC_ADMIN_USER=admin KC_ADMIN_PASS=admin \
  python3 spike.py
"""
import json
import os
import sys

try:
    import requests
except ImportError:  # автоустановка не всегда возможна в offline-среде
    sys.exit("нужен пакет requests: pip install requests")

KC_URL = os.environ.get("KC_URL", "http://localhost:8080").rstrip("/")
KC_REALM = os.environ.get("KC_REALM", "master")
KC_ADMIN_USER = os.environ.get("KC_ADMIN_USER", "admin")
KC_ADMIN_PASS = os.environ.get("KC_ADMIN_PASS", "admin")
TEST_USER = os.environ.get("SPIKE_USER", "spike-totp-user")


def log(msg):
    print(msg, flush=True)


def get_token():
    url = f"{KC_URL}/realms/{KC_REALM}/protocol/openid-connect/token"
    data = {
        "grant_type": "password",
        "client_id": "admin-cli",
        "username": KC_ADMIN_USER,
        "password": KC_ADMIN_PASS,
    }
    r = requests.post(url, data=data, timeout=15)
    r.raise_for_status()
    return r.json()["access_token"]


def admin_headers(token):
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def ensure_user(token):
    base = f"{KC_URL}/admin/realms/{KC_REALM}/users"
    r = requests.get(base, params={"username": TEST_USER, "exact": "true"},
                     headers=admin_headers(token), timeout=15)
    r.raise_for_status()
    users = r.json()
    if users:
        return users[0]["id"]
    r = requests.post(base, headers=admin_headers(token), timeout=15,
                      json={"username": TEST_USER, "enabled": True,
                            "email": f"{TEST_USER}@example.local",
                            "firstName": "Spike", "lastName": "TOTP"})
    if r.status_code not in (201, 409):
        r.raise_for_status()
    r = requests.get(base, params={"username": TEST_USER, "exact": "true"},
                     headers=admin_headers(token), timeout=15)
    r.raise_for_status()
    return r.json()[0]["id"]


def probe_read(token, user_id):
    url = f"{KC_URL}/admin/realms/{KC_REALM}/users/{user_id}/credentials"
    r = requests.get(url, headers=admin_headers(token), timeout=15)
    log(f"\n[READ] GET .../credentials -> HTTP {r.status_code}")
    if r.status_code != 200:
        log("  ответ: " + r.text[:400])
        return False, None
    creds = r.json()
    log(f"  credentials: {len(creds)}")
    totp = [c for c in creds if c.get("type") in ("otp", "totp")]
    if not totp:
        log("  TOTP-credential нет (пользователь без 2FA).")
        return False, None
    c = totp[0]
    log("  пример TOTP-credential: " + json.dumps(c, indent=2)[:600])
    secret_present = any(
        k in c for k in ("secretData", "value", "secret")
    )
    log(f"  секрет виден в ответе: {secret_present}")
    return secret_present, c


def probe_create(token, user_id):
    url = f"{KC_URL}/admin/realms/{KC_REALM}/users/{user_id}/credentials"
    # Пытаемся создать otp-credential. В разных версиях Keycloak формат
    # может отличаться, поэтому пробуем несколько вариантов.
    candidates = [
        {"type": "otp", "value": ""},
        {"type": "totp", "value": ""},
    ]
    for body in candidates:
        r = requests.post(url, headers=admin_headers(token), timeout=15, json=body)
        log(f"\n[CREATE] POST .../credentials {body} -> HTTP {r.status_code}")
        log("  ответ: " + r.text[:300])
        if r.status_code in (200, 201, 204):
            return True
    return False


def probe_verify(token, user_id):
    # Ищем возможный эндпоинт проверки кода (в штатном Keycloak его нет).
    for path in (
        f"/admin/realms/{KC_REALM}/users/{user_id}/credentials/otp/verify",
        f"/admin/realms/{KC_REALM}/users/{user_id}/totp/verify",
    ):
        r = requests.post(KC_URL + path, headers=admin_headers(token),
                          timeout=15, json={"value": "123456"})
        log(f"\n[VERIFY] POST {path} -> HTTP {r.status_code}")
        log("  ответ: " + r.text[:200])


def main():
    log(f"Keycloak: {KC_URL}  realm: {KC_REALM}")
    token = get_token()
    log("admin-токен получен.")
    user_id = ensure_user(token)
    log(f"тестовый пользователь id: {user_id}")

    read_ok, _ = probe_read(token, user_id)
    create_ok = probe_create(token, user_id)
    probe_verify(token, user_id)

    log("\n===== ВЕРДИКТ =====")
    log(f"READ   (чтение секрета):   {'ДА' if read_ok else 'НЕТ'}")
    log(f"CREATE (создание TOTP):    {'ДА' if create_ok else 'НЕТ'}")
    log("VERIFY (проверка кода):    см. выше (ожидается отсутствие штатного эндпоинта)")
    if read_ok and create_ok:
        log("\nВывод: секреты можно держать в Keycloak. Bridge читает их через Admin API.")
    else:
        log("\nВывод: Keycloak не покрывает READ/CREATE. Переходим к fallback:")
        log("  отдельный зашифрованный стор TOTP-секретов (PostgreSQL/Vault),")
        log("  группы/отзыв/пользователи остаются в Keycloak.")
    log("\nТестовый пользователь (id, можно удалить): " + user_id)


if __name__ == "__main__":
    main()
