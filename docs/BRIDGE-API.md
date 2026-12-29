# API 2f-bridge

Bridge — Python-сервис (только stdlib), который вызывает FreeRADIUS
(`rlm_rest`) на каждый Access-Request. Все ответы — `application/json`.

## Эндпоинты

| Метод | Путь | Назначение |
|---|---|---|
| GET | `/health` | liveness: `{"status":"ok"}` → 200 |
| GET | `/version` | `{"version":"1.0.0"}` → 200 |
| POST | `/auth` | проверка учётных данных и авторизации |

### POST /auth — запрос

```json
{
  "username": "alice",
  "password": "S3cret!123456",
  "nas_ip": "10.0.2.20",
  "calling_station": "10.1.1.1",
  "called_station": "10.0.2.20",
  "service_type": "Framed-User",
  "nas_identifier": "lin-web-01"
}
```

- `password` — комбинированное значение `<пароль><6 цифр TOTP>`.
- `called_station`/`nas_ip` — цель (target) для inventory; приоритет у
  `called_station`. `calling_station` — клиентский IP для аудита.
- Отсутствующие поля трактуются как `""`.
- Максимальный размер тела — 64 KiB.

### POST /auth — ответ

```json
{
  "accept": true,
  "reason": "ok",
  "reply_attributes": {
    "2f-User": "alice",
    "2f-Groups": "linux-prod,ops",
    "Reply-Message": "2f: access granted"
  }
}
```

При отказе:

```json
{"accept": false, "reason": "invalid_totp", "reply_attributes": {}}
```

### HTTP-статусы

| Статус | Смысл | Что делает FreeRADIUS (`rlm_rest`) |
|---|---|---|
| 200 | доступ разрешён (`accept=true`) | Access-Accept |
| 401 | доступ запрещён (`accept=false`) | Access-Reject |
| 400 | пустое/слишком большое тело, невалидный JSON | fail → отказ |
| 404 | неизвестный путь | — |
| 503 | внутренняя ошибка (исключение в authenticator) | fail → отказ (fail-closed) |

Именно HTTP-статус является решением accept/reject для FreeRADIUS; поле
`accept` в теле дублирует его для других потребителей.

### Причины отказа (`reason`)

| reason | Когда |
|---|---|
| `no_username` | пустой логин |
| `user_not_found` | пользователя нет в Keycloak |
| `user_disabled` | пользователь отключён (отзыв) |
| `invalid_password` | неверный пароль |
| `totp_required` | TOTP обязателен, но в credential его нет |
| `totp_not_enrolled` | код передан, но TOTP-секрет не заведён |
| `invalid_totp` | код не прошёл проверку |
| `target_unknown` | цель не определена при `BRIDGE_DENY_WHEN_TARGET_UNKNOWN=true` |
| `target_denied` | группы пользователя не пересекаются с группами target |
| `backend_error` | ошибка Keycloak/сети/непредвиденная — fail-closed |
| `ok` | доступ разрешён |

## Переменные окружения

См. `images/bridge/twof/config.py`. Пустая строка = значение по умолчанию.

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `KC_URL` | `http://localhost:8080` | базовый URL Keycloak |
| `KC_REALM` | `2f` | realm |
| `KC_ADMIN_USER` | `admin` | сервисный админ realm (2f-svc) |
| `KC_ADMIN_PASSWORD` | `` | его пароль |
| `KC_CLIENT_ID` | `2f-bridge` | клиент для password grant |
| `KC_CLIENT_SECRET` | `` | секрет клиента 2f-bridge |
| `KC_ADMIN_CLIENT_ID` | `admin-cli` | клиент для admin-токена |
| `KC_TIMEOUT` | `10` | таймаут HTTP к Keycloak |
| `KC_TOKEN_CACHE` | `true` | кэширование admin-токена |
| `BRIDGE_LISTEN` | `0.0.0.0:8000` | адрес HTTP-сервера |
| `BRIDGE_SECRET_PROVIDER` | `keycloak` | `keycloak` или `file` |
| `BRIDGE_SECRET_FILE` | `/var/lib/2f/totp-secrets.json` | файл TOTP-секретов |
| `BRIDGE_SECRET_KEY` | `` | Fernet-ключ (если есть cryptography) |
| `BRIDGE_INVENTORY_FILE` | `` | JSON inventory (пусто = без проверки групп) |
| `BRIDGE_AUDIT_FILE` | `` | файл аудита (пусто = stdout) |
| `BRIDGE_LOG_LEVEL` | `INFO` | уровень логов |
| `BRIDGE_REQUIRE_GROUP_MATCH` | `true` | включить проверку группа→сервер |
| `BRIDGE_DENY_WHEN_TARGET_UNKNOWN` | `false` | отказ, если target пуст |
| `TOTP_DIGITS` | `6` | цифр в коде |
| `TOTP_STEP` | `30` | шаг, сек |
| `TOTP_ALGO` | `sha1` | sha1/sha256/sha512/md5 |
| `TOTP_WINDOW` | `1` | окно ±шагов |
| `TOTP_REQUIRED` | `true` | TOTP обязателен для входа |

## Inventory (`BRIDGE_INVENTORY_FILE`)

```json
{
  "default_policy": "deny",
  "servers": {
    "10.0.2.20": {"groups": ["linux-prod"], "hostname": "lin-web-01"}
  }
}
```

- Ключи `servers` — target (NAS-IP-Address / Called-Station-Id), сравниваются
  без учёта регистра.
- Имена групп — **с учётом регистра** и должны точно совпадать с именами
  групп в Keycloak.
- Неизвестный target → `default_policy` (`deny` по умолчанию).
- Файл перечитывается при изменении mtime; ошибки JSON не роняют сервис
  (сохраняется прежнее состояние или пустой deny).

## Файл TOTP-секретов (`BRIDGE_SECRET_PROVIDER=file`)

```json
{"alice": "JBSWY3DPEHPK3PXP"}
```

- Base32, без пробелов; при наличии `cryptography` и `BRIDGE_SECRET_KEY`
  значения шифруются Fernet.
- Файл перечитывается при изменении mtime (порталу не нужен рестарт bridge).
- Права файла — `0600`; для контейнеров используется общий именованный volume.

## Аудит

Каждое решение пишется в audit-лог (`BRIDGE_AUDIT_FILE` или stdout):
тип события `auth`/`error`, пользователь, IP клиента, target, accepted,
reason, группы, `password_ok`, `totp_ok`. Пароли и TOTP-коды не логируются.
