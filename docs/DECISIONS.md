# Решения (ADR-lite)

Каждое решение: контекст → решение → альтернативы → статус.

## D-001: Linux-доступ через SSH + pam_radius

- **Статус:** принято, реализовано (`ansible/roles/linux_radius_client`).
- **Контекст:** 300 Linux-серверов нужно закрыть той же 2FA-схемой, что
  и Windows, без расхождения логики.
- **Решение:** Linux закрывается через SSH; второй фактор проверяется
  через `pam_radius_auth`, который шлёт PAP-запрос в тот же FreeRADIUS.
  Единая точка принуждения и единая логика для RDP и SSH.
- **Альтернативы:** RDP/xrdp на Linux; SSH + локальный `pam_oath` (теряется
  централизация и мгновенный отзыв).

## D-002: TOTP-секреты — Keycloak vs отдельный стор

- **Статус:** решено с fallback: по умолчанию файловый стор bridge;
  провайдер `keycloak` — best-effort (см. ниже).
- **Контекст:** Desired — хранить TOTP-секреты в Keycloak. Однако:
  1) Keycloak может не отдавать/не принимать секрет через Admin REST API
     (спайк `spikes/keycloak-totp-secret/`);
  2) Keycloak direct grant для пользователя с OTP-credential без параметра
     `otp` возвращает общий «Invalid user credentials», поэтому password
     grant не отличает «пароль верный, нужен OTP» от неверного пароля.
- **Решение:**
  - `SecretProvider` с двумя реализациями: `KeycloakSecretProvider`
    (Admin API, best-effort) и `FileSecretProvider` (JSON, опц. Fernet,
    hot-reload по mtime);
  - в поставке (`quadlets/bridge.container`) используется
    `BRIDGE_SECRET_PROVIDER=file`, секрет генерирует admin-portal;
  - Keycloak остаётся источником истины для пользователей, групп, ролей и
    отзыва; OTP-credential пользователям в Keycloak не заводится.
- **Альтернативы:** только Keycloak (ломается на direct-grant OTP);
  Vault (внешняя зависимость, позже).

## D-003: Оркестрация — Podman quadlets (systemd)

- **Статус:** принято, реализовано (`quadlets/`).
- **Контекст:** сервис разворачивается на хосте с Podman; нужна
  интеграция с systemd (автостарт, перезапуск, зависимости).
- **Решение:** каждый сервис — quadlet-юнит (`.container`), общий pod
  `2f.pod`. Юниты ставятся в `~/.config/containers/systemd/` (rootless)
  или `/etc/containers/systemd/` (system).
- **Альтернативы:** podman-compose; Kubernetes.

## D-004: Отзыв живых RDP/SSH-сессий

- **Статус:** открыт.
- **Контекст:** отключение в Keycloak запрещает новые подключения, но
  открытые RDP/SSH-сессии продолжают работать.
- **Варианты:** короткие таймауты переподключения; агент на сервере
  (Windows logoff / `pkill -u`); интеграция с NPS/RD Gateway.
- **Текущее:** портал умеет разлогинивать сессии Keycloak
  (`DELETE /users/{id}/sessions`) — это не RDP/SSH. Процедуру
  принудительного разрыва нужно утвердить для пилота.

## D-005: Авторизация группа→сервер и протокол на пилоте

- **Статус:** частично реализовано; открыт пункт протокола NPS.
- **Решение (реализовано):**
  - группы Keycloak = группы серверов; соответствие target→группы задаётся
    `inventory.json` (`default_policy`, `servers`), проверяется в bridge
    (`BRIDGE_REQUIRE_GROUP_MATCH=true`); target = `called_station` или
    `nas_ip`;
  - FreeRADIUS требует PAP (`User-Password`) и делегирует проверку bridge
    через `rlm_rest`; accept/reject определяется HTTP-статусом
    (200/401), ошибки → fail-closed;
  - Linux `pam_radius_auth` использует PAP.
- **Открыто (пилот):** NPS по умолчанию может слать MS-CHAPv2, который
  необратим в `<пароль><TOTP>`. Для пилота настраивается PAP
  (`docs/WINDOWS-NPS-GPO.md`); по итогам пилота решить, как поддержать
  MS-CHAPv2 (например, отдельный режим/прокси) или зафиксировать PAP.
- **Альтернативы:** NAP-политики на каждом сервере (600 хостов — дорого);
  отдельная policy point.

## D-006: Стек bridge и admin-portal

- **Статус:** принято, реализовано.
- **Контекст:** нужен минимальный стек без лицензий и внешних зависимостей.
- **Решение:**
  - bridge — Python 3.12, только stdlib (пакет `twof`): TOTP, audit,
    Keycloak-клиент (urllib), inventory, секрет-провайдеры, HTTP-сервер
    (`/health`, `/version`, `/auth`);
  - `/auth`: HTTP 200 = accept, 401 = reject, 400/404/503 — ошибки
    (fail-closed). Это соответствует `rlm_rest` (2xx → Access-Accept,
    401/403 → Access-Reject, прочее → fail);
  - admin-portal — Python stdlib, server-rendered HTML, OIDC
    authorization-code (клиент `2f-portal`), проверка роли `2f-admin`,
    Admin REST API Keycloak через сервисного пользователя `2f-svc`,
    общий с bridge файл TOTP-секретов;
  - FreeRADIUS: virtual server `twof`, `rlm_pap` + `rlm_rest`
    (`Auth-Type REST`), без хранения логики 2FA.
- **Альтернативы:** Go/Node для bridge (больше зависимостей); SPA
  (нужен отдельный frontend-стек).

## D-007: HA FreeRADIUS

- **Статус:** открыт.
- **Контекст:** 600 серверов в один RADIUS — единая точка отказа.
- **Варианты:** два FreeRADIUS за балансировщиком/anycast, репликация
  состояния (stateless), health-check через `/health` bridge; bridge
  масштабируется горизонтально (общий inventory/секреты).

## D-008: Формат ввода второго фактора (RDP UX)

- **Статус:** принято.
- **Решение:** в одном поле пароля `<пароль><6 цифр TOTP>`; bridge
  отделяет последние 6 цифр. Ограничение: пароль, оканчивающийся на 6
  цифр, трактуется неоднозначно; это компромисс ради отсутствия
  изменения UX `mstsc`.
