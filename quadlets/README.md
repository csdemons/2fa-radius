# Quadlets (Podman + systemd)

Юниты в этом каталоге устанавливаются в:
- `~/.config/containers/systemd/` — rootless (юниты работают от вашего uid);
- `/etc/containers/systemd/` — системно (root).

## Требования к хосту

- Linux с systemd (Ubuntu 24.04 LTS, Rocky/RHEL 9, Debian 12 + свежий Podman).
- **Podman >= 4.4** (лучше 4.9+/5.x) со встроенным Quadlet: `podman --version`.
- rootless-режим: пакеты `podman`, `uidmap`, `slirp4netns`/`passt`, `curl`,
  `git`; включённый linger: `loginctl enable-linger $USER`.
- 4 vCPU / 8 GB RAM / 40+ GB диска (Keycloak JVM + PostgreSQL + сервисы).
- Исходящий HTTPS для pull образов (`docker.io`, `quay.io`) или внутреннее
  зеркало.
- Сеть: входящий `1812/udp`, `1813/udp` — от тестовых NAS/серверов;
  `22/tcp` — администрирование. `8080`, `8000`, `3000` слушают только
  `127.0.0.1` (доступ через SSH-туннель).
- Порты публикуются в `2f.pod` (в `.container` с `Pod=` `PublishPort`
  запрещён Quadlet'ом).

## Сборка образов

    scripts/build.sh push     # собрать и запушить в ia-registry-01.rrcki.ru:5000
    # или локально на тестовой VM:
    REGISTRY=localhost scripts/build.sh
    sed -i 's#ia-registry-01.rrcki.ru:5000#localhost#' quadlets/*.container

## Установка

    cp quadlets/*.container quadlets/*.pod ~/.config/containers/systemd/
    # данные для импорта realm и инвентарь серверов
    sudo mkdir -p /etc/2f/keycloak
    sudo cp keycloak/realm-2f.json /etc/2f/keycloak/realm-2f.json
    sudo cp examples/inventory.example.json /etc/2f/inventory.json
    # для rootless + SELinux (:Z): файлы должны быть доступны пользователю
    sudo chown -R "$USER" /etc/2f
    systemctl --user daemon-reload
    systemctl --user start 2f-pod
    systemctl --user start postgres keycloak
    # дождаться готовности Keycloak (импорт realm), затем:
    systemctl --user start bridge freeradius admin-portal

## Порядок запуска

postgres → keycloak → bridge → freeradius / admin-portal.
Зависимости заданы через `Wants=`/`After=` в юнитах.

## Проверка

    curl -s http://127.0.0.1:8000/health
    curl -s http://127.0.0.1:8000/version
    curl -s http://127.0.0.1:3000/health
    curl -s http://127.0.0.1:8080/realms/2f/.well-known/openid-configuration
    systemctl --user status postgres keycloak bridge freeradius admin-portal --no-pager

## Примечания

- Пароли (`change-me`) и секреты клиентов по умолчанию согласованы между
  собой (`realm-2f.json` ↔ quadlets) — этого достаточно для тестового
  прогона, но **замените их перед production**.
- `clients.conf` FreeRADIUS (`images/freeradius/config/clients.conf`) и
  `KC_CLIENT_SECRET` бриджа должны совпадать с секретами из realm
  (`change-me-bridge-secret`) — заменить перед prod.
- FreeRADIUS и bridge слушают внутри pod'а; наружу опубликованы только
  нужные порты (1812/1813/udp для RADIUS, 8000 для bridge, 3000 для portal,
  8080/5432 — loopback).
- Для продакшена заменить `start-dev` Keycloak на `start` с настроенным
  TLS и `--hostname`.
- TOTP-секреты по умолчанию хранятся в именованном volume
  `2f-bridge-data` (`/var/lib/2f/totp-secrets.json`, режим 0600).
  `BRIDGE_SECRET_KEY` (Fernet) подхватится только если в образе есть
  `cryptography`; иначе стор работает в plaintext — защищайте диск.
- Портал использует тот же файл секретов через volume.
- Сброс к чистому импорту realm: остановить сервисы и удалить volume БД
  (`podman volume ls` → `systemd-2f-pgdata`).
