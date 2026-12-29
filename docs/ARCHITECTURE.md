# Архитектура сервиса 2f

## Назначение

Централизованные 2FA и привилегированный доступ для ~300 Windows (RDP)
и ~300 Linux (SSH) серверов. Администраторы управляются через портал
поверх Keycloak; каждое подключение проверяется единой точкой
принуждения (FreeRADIUS) против источника истины (Keycloak).

## Компоненты

| Компонент | Роль | Реализация |
|---|---|---|
| Keycloak | источник истины: users, groups (= группы серверов), роли, отзыв; OTP policy | `quay.io/keycloak/keycloak:26.0` + `keycloak/realm-2f.json` |
| PostgreSQL | БД Keycloak | `docker.io/library/postgres:16-alpine` |
| Bridge | сплит `<пароль><TOTP>`, проверка пароля в Keycloak, TOTP локально, группа→сервер по inventory, accept/reject | Python stdlib, `images/bridge/` (пакет `twof`) |
| FreeRADIUS | точка принуждения: PAP + `rlm_rest`; 200→Accept, 401→Reject, ошибки→fail-closed | `images/freeradius/` |
| Admin Portal | web-UI: OIDC-вход (роль `2f-admin`), пользователи/группы/отзыв/TOTP/inventory | Python stdlib, `images/admin-portal/` |
| Ansible | раскатка `pam_radius_auth` на Linux | `ansible/roles/linux_radius_client` |
| Windows | NPS + GPO | `docs/WINDOWS-NPS-GPO.md` |

## Потоки данных

### Аутентификация (RDP / SSH)

1. Админ подключается: `mstsc` (RDP) или `ssh` (Linux). В поле пароля —
   `<пароль><6 цифр TOTP>`.
2. NAS (NPS на Windows / `pam_radius_auth` на Linux) шлёт Access-Request
   в FreeRADIUS (1812/udp).
3. FreeRADIUS (virtual server `twof`):
   - требует `User-Password` (PAP), иначе reject;
   - `pap` расшифровывает пароль; `Auth-Type := REST`;
   - `rlm_rest` POST `/auth` в bridge с JSON `{username, password,
     nas_ip, calling_station, called_station, nas_identifier,
     service_type}`.
4. Bridge:
   - делит credential на пароль и TOTP;
   - Keycloak: пользователь существует и включён (отзыв);
   - Keycloak password grant (клиент `2f-bridge`): пароль верен?
   - TOTP-секрет из файлового стора (или Keycloak, best-effort), проверка
     кода с окном;
   - группы пользователя; inventory: группы ∩ группы target;
   - HTTP 200 + `reply_attributes` или HTTP 401 + `reason`.
5. FreeRADIUS: 200 → Access-Accept, 401 → Access-Reject, 5xx/ошибка →
   fail → Access-Reject (fail-closed).
6. NAS применяет решение (NPS/NAP-политики; на Linux — PAM).

Подробно — `docs/RDP-AUTH-FLOW.md`, API — `docs/BRIDGE-API.md`.

### Управление (админ)

1. Админ входит в Admin Portal через OIDC к Keycloak (клиент `2f-portal`,
   роль `2f-admin`).
2. Portal через Keycloak Admin REST API (сервисный пользователь
   `2f-svc`) управляет пользователями, группами, паролями, отзывом,
   сессиями; генерирует TOTP-секреты в общем с bridge файловом сторе;
   показывает inventory.
3. Keycloak — источник истины; следующая попытка аутентификации видит
   изменение (inventory/секреты hot-reload по mtime).

## Хранилища

- PostgreSQL — данные Keycloak.
- `2f-bridge-data` (named volume): `/var/lib/2f/totp-secrets.json`
  (TOTP, режим 0600, общий для bridge и portal) и `audit.jsonl`.
- `/etc/2f/inventory.json` — target→группы (hot-reload).
- `/etc/2f/keycloak/realm-2f.json` — импорт realm при старте Keycloak.

## Сложные места (риски)

1. **TOTP-секреты.** Основной путь — файловый стор (D-002); Keycloak
   best-effort провайдер. Причина — direct-grant OTP в Keycloak.
2. **Отзыв живых сессий.** Отключение в Keycloak блокирует новые
   подключения, но открытые RDP/SSH — OS-сессии (D-004, open).
3. **MS-CHAPv2 у NPS.** Необратим в пароль+TOTP; пилот на PAP
   (D-005, open).
4. **HA FreeRADIUS.** Один RADIUS на 600 серверов — SPOF (D-007, open).
5. **Экранирование JSON** в шаблоне `rlm_rest` для паролей с `"`/`\`.

## Не-цели (на сейчас)

- Запись сессий / session replay (PAM-аудит).
- MFA-провайдеры кроме TOTP (push, биометрия).
