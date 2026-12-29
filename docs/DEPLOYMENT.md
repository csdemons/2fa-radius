# Развёртывание 2f

Всё разворачивается через **Podman quadlets** (systemd). Внешние
зависимости — бесплатные/open-source образы: `postgres:16-alpine`,
`quay.io/keycloak/keycloak:26.0`, `python:3.12-slim` (наши bridge/portal).

## 1. Предварительные требования

- Linux-хост с Podman (rootless или root) и systemd, включёнными quadlets;
- доступ к внутреннему registry `ia-registry-01.rrcki.ru:5000`;
- порты: `1812/udp`, `1813/udp` (RADIUS); `127.0.0.1:8080` (Keycloak),
  `127.0.0.1:8000` (bridge), `127.0.0.1:3000` (portal), `127.0.0.1:5432`
  (PostgreSQL) — последние три слушают loopback;
- целевые серверы (NAS) должны иметь сетевой доступ к FreeRADIUS.

## 2. Сборка и пуш образов

    scripts/build.sh          # только сборка
    scripts/build.sh push     # сборка + push в registry

Собираются: `2f-bridge`, `2f-freeradius`, `2f-admin-portal`.

## 3. Подготовка данных на хосте

    sudo mkdir -p /etc/2f/keycloak
    sudo cp keycloak/realm-2f.json /etc/2f/keycloak/realm-2f.json
    sudo cp examples/inventory.example.json /etc/2f/inventory.json

- `/etc/2f/keycloak/realm-2f.json` — импортируется Keycloak при старте
  (`--import-realm`);
- `/etc/2f/inventory.json` — карта target → группы; правьте под свои
  серверы (NAS-IP-Address / Called-Station-Id);
- TOTP-секреты и аудит живут в именованном volume `2f-bridge-data`
  (`/var/lib/2f` внутри контейнеров bridge и portal).

## 4. Установка quadlets

    cp quadlets/*.container quadlets/*.pod ~/.config/containers/systemd/
    systemctl --user daemon-reload

Запуск (порядок важен только для первого старта, зависимости заданы в
юнитах):

    systemctl --user start 2f-pod
    systemctl --user start postgres keycloak
    # дождаться готовности Keycloak и импорта realm
    systemctl --user start bridge freeradius admin-portal

Проверка:

    curl -s http://127.0.0.1:8000/health      # {"status":"ok"}
    curl -s http://127.0.0.1:8000/version     # {"version":"1.0.0"}
    curl -s http://127.0.0.1:3000/health      # {"status":"ok"}

## 5. Секреты, которые обязательно заменить

| Где | Плейсхолдер | Комментарий |
|---|---|---|
| `quadlets/postgres.container` | `POSTGRES_PASSWORD=change-me` | БД |
| `quadlets/keycloak.container` | `KC_DB_PASSWORD`, bootstrap admin | должно совпадать с PG |
| `quadlets/bridge.container` | `KC_ADMIN_PASSWORD`, `KC_CLIENT_SECRET` | `2f-svc` и клиент `2f-bridge` |
| `quadlets/admin-portal.container` | `PORTAL_CLIENT_SECRET`, `PORTAL_SESSION_SECRET`, `KEYCLOAK_ADMIN_PASSWORD` | |
| `images/freeradius/config/clients.conf` | `secret = change-me` | RADIUS shared secret для NAS |
| `keycloak/realm-2f.json` | пароли пользователей, секреты клиентов | до первого импорта |

Пользователи realm по умолчанию:

- `2f-admin` / `change-me` — роль `2f-admin`, группа `ops` (вход в портал);
- `2f-svc` / `change-me` — сервисный админ (`realm-management: realm-admin`)
  для Admin REST API (bridge и portal);
- `alice` / `change-me` — демо-пользователь в группе `linux-prod`.

После первого входа смените пароли/отключите демо-пользователя.

## 6. Keycloak

- Realm `2f` создаётся из `keycloak/realm-2f.json` при старте
  (`--import-realm`). Файл смонтирован в `/opt/keycloak/data/import/`.
- Клиенты: `2f-bridge` (confidential, direct access grants — для проверки
  пароля), `2f-portal` (confidential, standard flow, redirect
  `http://localhost:3000/*`), `admin-cli` (public, direct access grants —
  admin-токен).
- Группы = группы серверов: `linux-prod`, `win-servers`, `dmz`, `ops`.
  Создавайте новые группы в портале/консоли и синхронизируйте с
  `inventory.json` (имена групп регистрозависимы!).
- OTP policy: TOTP, 6 цифр, 30 с, HmacSHA1, look-ahead window 1 — совпадает
  с `TOTP_*` в bridge.
- Если Keycloak уже поднимался с этим volume, повторный импорт не
  перезаписывает существующий realm; для чистого импорта удалите volume БД.

## 7. TOTP-секреты

По умолчанию bridge работает с файловым стором
(`BRIDGE_SECRET_PROVIDER=file`, `/var/lib/2f/totp-secrets.json`).

- Портал (раздел «Пользователи» → пользователь → TOTP) генерирует
  Base32-секрет и показывает `otpauth://`-URI. Секрет попадает в общий
  volume; bridge подхватывает его без рестарта (hot-reload по mtime).
- Пользователь сканирует QR/вводит URI в приложение (Google
  Authenticator, FreeOTP, Microsoft Authenticator) и вводит при логине
  `<пароль><6 цифр>`.
- Защита файла: права `0600`, диск с шифрованием. Для Fernet
  (`BRIDGE_SECRET_KEY`) в образе bridge нужен пакет `cryptography`
  (сейчас образ stdlib-only, поэтому ключ не применяется — будет
  предупреждение в лог и plaintext).
- Альтернатива: `BRIDGE_SECRET_PROVIDER=keycloak` читает TOTP-credential
  из Keycloak (D-002, best-effort). **Осторожно:** при заведённом в
  Keycloak OTP-credential password grant без `otp` возвращает общий
  «Invalid user credentials» — см. `docs/DECISIONS.md`.

## 8. FreeRADIUS и NAS

- `images/freeradius/config/clients.conf` (запечён в образ) — замените
  `secret` и подсеть на свои; для production лучше отдельные `client`-блоки
  на каждый NAS с уникальным секретом.
- Виртуальный сервер `twof` (`sites-enabled/2f`) слушает 1812/1813 udp,
  требует PAP (`User-Password`), делегирует проверку bridge через
  `mods-enabled/rest` (`http://127.0.0.1:8000/auth`).
- Linux: `ansible/` — роль `linux_radius_client` (`pam_radius_auth`).
- Windows: `docs/WINDOWS-NPS-GPO.md` (NPS + GPO).

Проверка RADIUS без реальных NAS (пример; TOTP должен быть текущим):

    # alice, пароль change-me, код 123456:
    echo "User-Name = alice, User-Password = change-me123456, NAS-IP-Address = 10.0.2.20" \
      | radclient -x 127.0.0.1:1812 auth change-me

Ожидаем `Access-Accept` при верном пароле+TOTP+группе и `Access-Reject`
в остальных случаях. Для локального клиента `localhost` секрет —
`change-me` из `clients.conf`.

## 9. Admin Portal

- URL по умолчанию `http://127.0.0.1:3000` (loopback). Для удалённого
  доступа поставьте TLS-прокси и измените `PORTAL_BASE_URL` и redirect URI
  клиента `2f-portal` в Keycloak.
- Вход: OIDC authorization-code; пускает только при наличии realm-роли
  `2f-admin`.
- Возможности: список/поиск/создание пользователей, включение/отключение
  (отзыв), сброс пароля, управление группами, генерация/удаление
  TOTP-секрета, разлогин сессий Keycloak, просмотр inventory, управление
  группами.
- Сессия портала — подписанная HMAC-cookie; CSRF-токен в каждой форме.

## 10. Production checklist

- [ ] Заменить все `change-me` (БД, Keycloak, RADIUS, клиенты, сессии).
- [ ] Keycloak: `start` (не `start-dev`), TLS, `--hostname`, внешний reverse
      proxy; бэкап БД PostgreSQL.
- [ ] FreeRADIUS: per-host secrets в `clients.conf`; firewall (1812/1813
      только от серверов); при необходимости HA (D-007, open).
- [ ] Bridge: `BRIDGE_INVENTORY_FILE` заполнен; `BRIDGE_DENY_WHEN_TARGET_UNKNOWN`
      по политике; аудит-файл ротируется.
- [ ] Диск с TOTP-секретами зашифрован/ограничен; план ротации секретов.
- [ ] Отзыв живых сессий (D-004) — утвердить процедуру/таймауты.
- [ ] Мониторинг `/health` bridge и portal, алерты на `backend_error`.
