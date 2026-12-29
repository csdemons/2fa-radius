# Quadlets (Podman + systemd)

Юниты в этом каталоге устанавливаются в:
- `~/.config/containers/systemd/` — rootless ( юниты работают от вашего uid );
- `/etc/containers/systemd/` — системно (root).

## Установка

    cp quadlets/*.container quadlets/*.pod ~/.config/containers/systemd/
    # данные для импорта realm и инвентарь серверов
    sudo mkdir -p /etc/2f/keycloak
    sudo cp keycloak/realm-2f.json /etc/2f/keycloak/realm-2f.json
    sudo cp examples/inventory.example.json /etc/2f/inventory.json
    systemctl --user daemon-reload
    systemctl --user start 2f-pod
    systemctl --user start postgres keycloak bridge freeradius admin-portal

## Порядок запуска

postgres → keycloak → bridge → freeradius / admin-portal.
Зависимости заданы через `Wants=`/`After=` в юнитах.

## Примечания

- Пароли (`change-me`) вынести в переменные окружения / secret-файлы
  перед production.
- `clients.conf` FreeRADIUS и `KC_CLIENT_SECRET` бриджа должны совпадать
  с секретами из realm (`change-me-bridge-secret`) — заменить перед prod.
- FreeRADIUS и bridge слушают внутри pod'а; наружуpublished только
  нужные порты (1812/1813/udp для RADIUS, 8000 для bridge, 3000 для portal).
- Для продакшена заменить `start-dev` Keycloak на `start` с настроенным
  TLS и `--hostname`.
- TOTP-секреты по умолчанию хранятся в именованном volume
  `2f-bridge-data` (`/var/lib/2f/totp-secrets.json`, режим 0600).
  `BRIDGE_SECRET_KEY` (Fernet) подхватится только если в образе есть
  `cryptography`; иначе стор работает в plaintext — защищайте диск.
- Портал (если включён) использует тот же файл секретов через volume.
