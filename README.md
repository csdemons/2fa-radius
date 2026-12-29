# 2f — централизованный 2FA / PAM для RDP и SSH

Внутренний сервис двойной аутентификации и привилегированного доступа
для ~300 Windows-серверов (RDP) и ~300 Linux-серверов (SSH).

- Единая точка принуждения: **FreeRADIUS** (RDP через NPS/NAP, SSH через
  `pam_radius_auth`).
- Источник истины: **Keycloak** (пользователи, группы = группы серверов,
  роли, отзыв) + PostgreSQL.
- Мозг: **2f-bridge** (Python stdlib) — сплит `<пароль><TOTP>`, проверка
  пароля/отзыва в Keycloak, проверка TOTP и группа→сервер по inventory,
  accept/reject.
- Управление: **2f-admin-portal** (Python stdlib, OIDC-вход через
  Keycloak) — пользователи, группы, отзыв, TOTP, инвентарь.
- Всё в **Podman** (quadlets/systemd); образы — во внутреннем registry.
  Бюджет: только free/open-source.

## Статус

Реализован рабочий MVP: bridge (`images/bridge/`, пакет `twof`) с
тестами, конфигурация FreeRADIUS (`rlm_rest` + PAP), realm Keycloak
(`keycloak/realm-2f.json`), admin-portal, Ansible-роль для Linux,
документация. Открытые вопросы: D-004 (отзыв живых сессий),
D-005 (MS-CHAPv2 у NPS — для пилота PAP), D-007 (HA) — см.
`docs/DECISIONS.md`.

## Архитектура (кратко)

    Админы ──▶ Admin Portal (OIDC, роль 2f-admin) ──▶ Keycloak Admin REST
                                                        │
    NAS (NPS / pam_radius_auth) ─▶ FreeRADIUS ──▶ Bridge ─┘ (users/groups/отзыв)
                                   (PAP + rest)   │  TOTP-секрет (файловый стор)
                                                  └─ inventory: группа→сервер
    FreeRADIUS: HTTP 200 → Access-Accept, 401 → Access-Reject, ошибка → fail-closed

Подробно: `docs/ARCHITECTURE.md`, `docs/RDP-AUTH-FLOW.md`,
`docs/BRIDGE-API.md`.

## Структура репозитория

    docs/        архитектура, решения, потоки, API, деплой, тесты, Windows NPS/GPO
    keycloak/    realm-2f.json (клиенты, группы, роли, OTP policy, пользователи)
    examples/    inventory.example.json (target → группы)
    images/      bridge (Python), freeradius (config + Containerfile), admin-portal
    quadlets/    Podman quadlet-юниты (systemd) + README
    ansible/     роль linux_radius_client (pam_radius_auth) + site.yml
    scripts/     build.sh (сборка/пуш образов)
    registry/    работа с внутренним registry
    spikes/      спайк доступа к TOTP-секретам Keycloak (D-002)

## Быстрый старт

    scripts/build.sh push     # собрать и запушить образы
    sudo mkdir -p /etc/2f/keycloak
    sudo cp keycloak/realm-2f.json /etc/2f/keycloak/realm-2f.json
    sudo cp examples/inventory.example.json /etc/2f/inventory.json
    cp quadlets/*.container quadlets/*.pod ~/.config/containers/systemd/
    systemctl --user daemon-reload
    systemctl --user start 2f-pod
    systemctl --user start postgres keycloak
    systemctl --user start bridge freeradius admin-portal

Портал: `http://127.0.0.1:3000` (вход `2f-admin` / `change-me`).
Bridge: `http://127.0.0.1:8000/health`.

> Все пароли `change-me` — плейсхолдеры; замените их перед
> использованием (см. `docs/DEPLOYMENT.md`, раздел «Секреты»).

## Тесты

    cd images/bridge
    PYTHONPATH=. python3 -m unittest discover -s tests -v

Или в контейнере (см. `docs/TESTING.md`):

    podman run --rm -v "$PWD/images/bridge:/app:Z" -w /app \
      docker.io/library/python:3.12-slim \
      sh -c 'PYTHONPATH=/app python -m unittest discover -s tests -v'

## Документация

- `docs/ARCHITECTURE.md` — компоненты, потоки, риски;
- `docs/RDP-AUTH-FLOW.md` — сквозной поток RDP/SSH, отзыв, ограничения;
- `docs/BRIDGE-API.md` — API `/auth`, статусы, причины, env-переменные;
- `docs/DEPLOYMENT.md` — развёртывание, секреты, проверка, production checklist;
- `docs/TESTING.md` — тесты и контракты;
- `docs/WINDOWS-NPS-GPO.md` — NPS + GPO для Windows;
- `docs/DECISIONS.md` — принятые решения (D-001…D-008);
- `ansible/README.md` — раскатка Linux RADIUS-клиентов.
