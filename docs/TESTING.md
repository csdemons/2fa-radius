# Тестирование

Bridge и его пакет `twof` — только Python stdlib, тесты — `unittest`.
Внешний Keycloak/HTTP не требуется: `urllib` и модули мокаются.

## Запуск

Локально (Python 3.11+):

    cd images/bridge
    PYTHONPATH=. python3 -m unittest discover -s tests -v

В контейнере (если Python на хосте нет):

    podman run --rm -v "$PWD/images/bridge:/app:Z" -w /app \
      docker.io/library/python:3.12-slim \
      sh -c 'PYTHONPATH=/app python -m unittest discover -s tests -v'

Портал (`images/admin-portal/portal.py`) — stdlib-модуль без собственных
тестов; его синтаксис проверяйте `python -m py_compile portal.py`.

## Что покрыто

| Файл | Покрытие |
|---|---|
| `tests/test_totp.py` | HOTP/TOTP против RFC 4226/6238 (SHA1/256/512), окно, Base32 |
| `tests/test_audit.py` | события аудита, отсутствие credential-полей, close() |
| `tests/test_auth.py` | split_credentials, полный поток Authenticator: accept/reject, TOTP, inventory, fail-closed |
| `tests/test_keycloak.py` | admin-токен и кэш, поиск пользователя, группы (list[str]), TOTP-секрет из `secretData`, классификация password grant, сетевые ошибки → `KeycloakError` |
| `tests/test_inventory.py` | lookup, регистр target/групп, default_policy, hot-reload, битый JSON |
| `tests/test_server.py` | HTTP: /health, /version, /auth (200 accept, 401 reject, 400, 404), 503 при падении authenticator |
| `tests/test_config.py` | `load_config(env=...)`: значения по умолчанию, переопределения, bool/int, rstrip URL |

## Важные контракты (на них завязаны тесты)

- `/auth`: 200 = accept, 401 = reject, 400 = bad request, 503 = ошибка
  (freeRADIUS `rlm_rest` трактует 2xx как accept, 401/403 как reject).
- `KeycloakClient.get_admin_token(user, password, *, client_id=...)` —
  `client_id` только именованный аргумент.
- `get_user_groups` возвращает `list[str]` (имена групп), не dict.
- `Inventory.allowed_groups` возвращает `set` или `None`; группы
  регистрозависимы, ключи target — нет.
- `FileSecretProvider` перечитывает файл при изменении mtime.

## Проверка без Python (Windows-хост)

Если в среде нет Python, тесты не запускаются локально; конфигурационные
JSON-файлы можно проверить PowerShell:

    Get-Content -Raw keycloak/realm-2f.json | ConvertFrom-Json

## Ручная проверка стека

См. `docs/DEPLOYMENT.md` (radclient-пример) и `docs/RDP-AUTH-FLOW.md`.
